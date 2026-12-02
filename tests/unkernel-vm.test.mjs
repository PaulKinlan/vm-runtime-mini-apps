import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createKernel, MemoryFs } from "unkernel";
import {
  createInitialWorkspaceTree,
  createLaunchAppCommand,
  createMiniAppHostBroker,
} from "../public/lib/mini-app-host.js";

describe("real unkernel Linux 7.x runtime and /run/kw/bin/launch-app", () => {
  it("boots offline Linux 7.x, executes /workspace commands, runs /run/kw/bin/launch-app, and enforces MessagePort bridge", async () => {
    const workspaceFs = new MemoryFs(createInitialWorkspaceTree());
    const launchedEvents = [];
    const launchAppCmd = createLaunchAppCommand(workspaceFs, (ev) => {
      launchedEvents.push(ev);
    });

    const vm = await createKernel({
      memoryMiB: 112,
      mounts: {
        "/workspace": workspaceFs,
      },
      commands: {
        "launch-app": launchAppCmd,
      },
    });

    try {
      const uname = await vm.exec("uname", ["-sr"]);
      assert.equal(uname.exitCode, 0);
      assert.match(uname.stdout, /^Linux 7\./);

      // Verify awk over /workspace/metrics.csv
      const awkRes = await vm.exec("awk", [
        "-F,",
        "NR>1 { tot+=$5 } END { print tot }",
        "/workspace/metrics.csv",
      ]);
      assert.equal(awkRes.exitCode, 0);
      assert.equal(awkRes.stdout.trim(), "843500");

      // Verify grep + sha256sum + wc on /workspace/app.log
      const grepRes = await vm.exec("grep", ["-c", "ERROR", "/workspace/app.log"]);
      assert.equal(grepRes.exitCode, 0);
      assert.equal(grepRes.stdout.trim(), "3");

      const shaRes = await vm.exec("sha256sum", ["/workspace/app.log"]);
      assert.equal(shaRes.exitCode, 0);
      assert.match(shaRes.stdout.trim(), /^[a-f0-9]{64}\s+\/workspace\/app\.log$/);

      // Verify /run/kw/bin/launch-app --list and --file
      const listRes = await vm.exec("/run/kw/bin/launch-app", ["--list"]);
      assert.equal(listRes.exitCode, 0);
      assert.match(listRes.stdout, /\/workspace\/apps\/csv-revenue\.html/);
      assert.match(listRes.stdout, /\/workspace\/apps\/todo-checklist\.html/);
      assert.match(listRes.stdout, /\/workspace\/apps\/log-digest\.html/);

      const fileLaunch = await vm.exec("/run/kw/bin/launch-app", [
        "--file",
        "/workspace/apps/csv-revenue.html",
        "CSV Revenue Chart",
      ]);
      assert.equal(fileLaunch.exitCode, 0);
      const parsedFileLaunch = JSON.parse(fileLaunch.stdout.trim());
      assert.equal(parsedFileLaunch.ok, true);
      assert.equal(parsedFileLaunch.slug, "csv-revenue");
      assert.equal(launchedEvents.length, 1);
      assert.equal(launchedEvents[0].slug, "csv-revenue");

      // Verify piping custom HTML into /run/kw/bin/launch-app saves to /workspace/apps/
      const customHtml = "<!DOCTYPE html><html><body><h1>Live Guest App</h1></body></html>";
      const stdinLaunch = await vm.exec(
        "/run/kw/bin/launch-app",
        ["guest-custom", "Guest Custom App"],
        { input: customHtml }
      );
      assert.equal(stdinLaunch.exitCode, 0);
      assert.equal(workspaceFs.exists("/apps/guest-custom.html"), true);
      assert.equal(workspaceFs.readText("/apps/guest-custom.html"), customHtml);
      assert.equal(launchedEvents.length, 2);
      assert.equal(launchedEvents[1].slug, "guest-custom");

      // End-to-end MessagePort broker wired to live Linux VM
      const channel = new MessageChannel();
      const broker = createMiniAppHostBroker({
        port: channel.port1,
        appId: "live-vm-test",
        vmClient: {
          async readFile(workspacePath) {
            const rel = workspacePath.slice("/workspace".length);
            const content = workspaceFs.readText(rel);
            return { path: workspacePath, content, bytes: content.length };
          },
          async writeFile(workspacePath, content) {
            const rel = workspacePath.slice("/workspace".length);
            workspaceFs.writeFile(rel, content);
            return { path: workspacePath, bytes: content.length };
          },
          async listFiles(workspaceDir) {
            const rel = workspaceDir === "/workspace" ? "/" : workspaceDir.slice("/workspace".length);
            return { dir: workspaceDir, entries: workspaceFs.list(rel) };
          },
          async exec(command, args) {
            const t0 = performance.now();
            const r = await vm.exec(command, args, { cwd: "/workspace" });
            return {
              stdout: r.stdout,
              stderr: r.stderr,
              exitCode: r.exitCode,
              durationMs: Math.max(1, Math.round(performance.now() - t0)),
            };
          },
        },
      });

      const pending = new Map();
      channel.port2.addEventListener("message", (ev) => {
        const msg = ev.data;
        if (msg.type === "rpc:res") {
          const p = pending.get(msg.id);
          if (p) {
            pending.delete(msg.id);
            if (msg.ok) p.resolve(msg.result);
            else p.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
          }
        }
      });
      channel.port2.start();

      const rpc = (id, method, params) =>
        new Promise((resolve, reject) => {
          pending.set(id, { resolve, reject });
          channel.port2.postMessage({ type: "rpc:req", id, method, params });
        });

      try {
        const wcResult = await rpc("wc1", "exec", {
          command: "wc",
          args: ["-l", "/workspace/metrics.csv"],
        });
        assert.equal(wcResult.exitCode, 0);
        assert.match(wcResult.stdout.trim(), /^13\s+\/workspace\/metrics\.csv$/);

        // Verify the exact CSV blueprint AWK summary and top-product commands pass broker policy + Linux awk
        const csvAll = await rpc("awk_all", "exec", {
          command: "awk",
          args: [
            "-F,",
            'NR>1 { reg[$1]+=$5; units[$1]+=$4; tot+=$5; u+=$4 } END { for (k in reg) printf "ROW\\t%s\\t%d\\t%d\\n", k, units[k], reg[k]; printf "TOTAL\\t%d\\t%d\\n", u, tot }',
            "/workspace/metrics.csv",
          ],
        });
        assert.equal(csvAll.exitCode, 0);
        assert.match(csvAll.stdout, /TOTAL\t1337\t843500/);

        const csvRegion = await rpc("awk_eu", "exec", {
          command: "awk",
          args: [
            "-F,",
            "-v",
            "r=Europe",
            'NR>1 && $1==r { prod[$3]+=$5; units[$3]+=$4; tot+=$5; u+=$4 } END { for (k in prod) printf "ROW\\t%s\\t%d\\t%d\\n", k, units[k], prod[k]; printf "TOTAL\\t%d\\t%d\\n", u, tot }',
            "/workspace/metrics.csv",
          ],
        });
        assert.equal(csvRegion.exitCode, 0);
        assert.match(csvRegion.stdout, /TOTAL\t428\t265200/);

        const topProd = await rpc("awk_top", "exec", {
          command: "awk",
          args: [
            "-F,",
            'NR>1 { p[$3]+=$5 } END { for (k in p) printf "%d\\t%s\\n", p[k], k }',
            "/workspace/metrics.csv",
          ],
        });
        assert.equal(topProd.exitCode, 0);
        assert.match(topProd.stdout, /400200\tEdge Runtime/);

        // Verify log inspector grep + head + sha256sum through broker
        const logGrep = await rpc("log_grep", "exec", {
          command: "grep",
          args: ["-n", "ERROR", "/workspace/app.log"],
        });
        assert.equal(logGrep.exitCode, 0);
        assert.match(logGrep.stdout, /sandbox-guard/);

        const logSha = await rpc("log_sha", "exec", {
          command: "sha256sum",
          args: ["/workspace/app.log"],
        });
        assert.equal(logSha.exitCode, 0);
        assert.match(logSha.stdout.trim(), /^[a-f0-9]{64}\s+\/workspace\/app\.log$/);

        await assert.rejects(
          () => rpc("bad1", "exec", { command: "rm", args: ["-rf", "/workspace"] }),
          /COMMAND_NOT_ALLOWED/
        );
        await assert.rejects(
          () => rpc("bad2", "readFile", { path: "/etc/shadow" }),
          /OUTSIDE_WORKSPACE_DENIED/
        );
        // Confirm /workspace/metrics.csv is intact after blocked rm -rf
        assert.equal(workspaceFs.exists("/metrics.csv"), true);
      } finally {
        broker.dispose();
        channel.port2.close();
      }
    } finally {
      await vm.stop();
    }
  });
});
