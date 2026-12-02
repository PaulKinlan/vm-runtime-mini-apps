import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  ALLOWED_VM_COMMANDS,
  BLUEPRINT_APPS,
  HOSTILE_PROBE_APP,
  createMiniAppHostBroker,
  extractHtmlFromLlmOutput,
  matchPromptToBlueprint,
  normalizeWorkspacePath,
  validateAppSlug,
  validateVmExecRequest,
} from "../public/lib/mini-app-host.js";

describe("mini-app-host path & command policy", () => {
  it("normalizes valid /workspace paths and rejects traversal or outside paths", () => {
    const okAbs = normalizeWorkspacePath("/workspace/metrics.csv");
    assert.equal(okAbs.ok, true);
    assert.equal(okAbs.workspacePath, "/workspace/metrics.csv");
    assert.equal(okAbs.relativePath, "metrics.csv");

    const okRel = normalizeWorkspacePath("apps/csv-revenue.html");
    assert.equal(okRel.ok, true);
    assert.equal(okRel.workspacePath, "/workspace/apps/csv-revenue.html");

    const okRoot = normalizeWorkspacePath("/workspace", { allowRoot: true });
    assert.equal(okRoot.ok, true);
    assert.equal(okRoot.workspacePath, "/workspace");

    for (const bad of [
      "/etc/shadow",
      "/etc/passwd",
      "/proc/self/environ",
      "/workspace/../etc/shadow",
      "/workspace/%2e%2e/etc/shadow",
      "../etc/passwd",
      "apps\\..\\secret",
      "/workspace/file\0.txt",
      "",
    ]) {
      const res = normalizeWorkspacePath(bad);
      assert.equal(res.ok, false, `Expected denial for path: ${bad}`);
    }
  });

  it("allows only the 6 allowlisted commands and blocks destructive commands, shells, and unsafe flags", () => {
    assert.deepEqual([...ALLOWED_VM_COMMANDS], ["awk", "grep", "sha256sum", "wc", "sort", "head"]);

    const okAwk = validateVmExecRequest("awk", ["-F,", "NR>1 { s+=$5 } END { print s }", "/workspace/metrics.csv"]);
    assert.equal(okAwk.ok, true);

    const okGrep = validateVmExecRequest("grep", ["-n", "ERROR", "/workspace/app.log"]);
    assert.equal(okGrep.ok, true);

    const okSha = validateVmExecRequest("sha256sum", ["app.log"]);
    assert.equal(okSha.ok, true);
    assert.deepEqual(okSha.args, ["/workspace/app.log"]);

    const deniedCases = [
      ["rm", ["-rf", "/workspace"]],
      ["sh", ["-c", "cat /etc/shadow"]],
      ["cat", ["/workspace/metrics.csv"]],
      ["wget", ["https://evil.example"]],
      ["awk", ['BEGIN { system("rm -rf /workspace") }', "/workspace/metrics.csv"]],
      ["awk", ['{ getline < "/etc/shadow"; print }', "/workspace/metrics.csv"]],
      ["awk", ["-f", "/etc/passwd", "/workspace/metrics.csv"]],
      ["grep", ["-f", "/etc/shadow", "/workspace/app.log"]],
      ["grep", ["root", "/etc/shadow"]],
      ["sha256sum", ["/etc/shadow"]],
      ["sort", ["-o", "/workspace/pwn", "/workspace/metrics.csv"]],
      ["head", ["-n", "5", "../etc/passwd"]],
    ];

    for (const [cmd, args] of deniedCases) {
      const res = validateVmExecRequest(cmd, args);
      assert.equal(res.ok, false, `Expected denial for ${cmd} ${JSON.stringify(args)}`);
    }
  });

  it("validates app slugs, prompt blueprint matching, and LLM HTML extraction", () => {
    assert.equal(validateAppSlug("csv-revenue").ok, true);
    assert.equal(validateAppSlug("../escape").ok, false);
    assert.equal(validateAppSlug("Bad Space").ok, false);

    assert.equal(BLUEPRINT_APPS.length, 3);
    assert.equal(matchPromptToBlueprint("chart revenue from metrics.csv").slug, "csv-revenue");
    assert.equal(matchPromptToBlueprint("open my markdown todo list").slug, "todo-checklist");
    assert.equal(matchPromptToBlueprint("inspect error log sha256 digest").slug, "log-digest");
    assert.equal(matchPromptToBlueprint("run hostile attack escape probe").slug, HOSTILE_PROBE_APP.slug);

    const custom = matchPromptToBlueprint("summarize workspace files");
    assert.equal(custom.matchedBlueprint, "custom-template");
    assert.match(custom.html, /document\.modelContext\.registerTool/);

    const extracted = extractHtmlFromLlmOutput("```html\n<!DOCTYPE html><html><body>Hi</body></html>\n```");
    assert.equal(extracted.ok, true);
    assert.match(extracted.html || "", /<body>Hi<\/body>/);
    assert.equal(extractHtmlFromLlmOutput("plain text without tags").ok, false);
  });

  it("enforces MessagePort capability bridge allowlist and WebMCP tool calls", async () => {
    const channel = new MessageChannel();
    const audits = [];
    const registered = [];
    const messages = [];
    const mockFiles = new Map([["/workspace/TODO.md", "- [ ] Initial task\n"]]);

    const broker = createMiniAppHostBroker({
      port: channel.port1,
      appId: "unit-app",
      vmClient: {
        async readFile(p) {
          const content = mockFiles.get(p) ?? "";
          return { path: p, content, bytes: content.length };
        },
        async writeFile(p, content) {
          mockFiles.set(p, content);
          return { path: p, bytes: content.length };
        },
        async listFiles(dir) {
          return { dir, entries: ["TODO.md"] };
        },
        async exec(cmd, args) {
          return { stdout: `${cmd}:${args.join(" ")}`, stderr: "", exitCode: 0, durationMs: 2 };
        },
      },
      onToolRegister: (t) => registered.push(t),
      onVoiceMessage: (m) => messages.push(m),
      onAudit: (e) => audits.push(e),
    });

    const clientPort = channel.port2;
    const pending = new Map();
    clientPort.addEventListener("message", (ev) => {
      const msg = ev.data;
      if (msg.type === "rpc:res") {
        const p = pending.get(msg.id);
        if (p) {
          pending.delete(msg.id);
          if (msg.ok) p.resolve(msg.result);
          else p.reject(new Error(`${msg.error.code}: ${msg.error.message}`));
        }
      } else if (msg.type === "webmcp:invoke") {
        clientPort.postMessage({
          type: "webmcp:result",
          callId: msg.callId,
          ok: true,
          result: { echoed: msg.args },
        });
      }
    });
    clientPort.start();

    const rpc = (id, method, params) =>
      new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        clientPort.postMessage({ type: "rpc:req", id, method, params });
      });

    try {
      const readOk = await rpc("1", "readFile", { path: "/workspace/TODO.md" });
      assert.match(readOk.content, /Initial task/);

      await assert.rejects(
        () => rpc("2", "readFile", { path: "/etc/shadow" }),
        /OUTSIDE_WORKSPACE_DENIED/
      );

      await assert.rejects(
        () => rpc("3", "exec", { command: "rm", args: ["-rf", "/workspace"] }),
        /COMMAND_NOT_ALLOWED/
      );

      clientPort.postMessage({
        type: "webmcp:register",
        tool: {
          name: "ping_tool",
          description: "Echo arguments back to the Room.",
          inputSchema: { type: "object", properties: {} },
        },
      });
      clientPort.postMessage({ type: "voicebox:message", text: "Mini-app ready" });

      await new Promise((r) => setTimeout(r, 20));
      assert.equal(registered.length, 1);
      assert.equal(registered[0].name, "ping_tool");
      assert.deepEqual(messages, ["Mini-app ready"]);

      const toolRes = await broker.invokeTool("ping_tool", { region: "APAC" });
      assert.deepEqual(toolRes, { echoed: { region: "APAC" } });

      assert.ok(audits.some((a) => a.decision === "DENY" && a.op === "vm:readFile"));
      assert.ok(audits.some((a) => a.decision === "DENY" && a.op === "vm:exec"));
      assert.ok(audits.some((a) => a.decision === "ALLOW" && a.op === "webmcp:invoke"));
    } finally {
      broker.dispose();
      clientPort.close();
    }
  });
});
