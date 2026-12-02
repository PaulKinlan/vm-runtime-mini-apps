import {
  createKernel,
  MemoryFs,
  bundledKernelUrl,
  checkSupport,
} from "/vendor/unkernel/0.3.0-261202-b033dc7/web.mjs";
import {
  WORKSPACE_ROOT,
  createInitialWorkspaceTree,
  createLaunchAppCommand,
  normalizeWorkspacePath,
  validateVmExecRequest,
} from "/lib/mini-app-host.js";

let vm = null;
let workspaceFs = null;
let bootDurationMs = 0;
let kernelBanner = "";

function listWorkspaceTree() {
  if (!workspaceFs) return [];
  const entries = [];
  const walk = (memDir) => {
    const names = workspaceFs.list(memDir).slice().sort();
    for (const name of names) {
      const fullMem = memDir === "/" ? `/${name}` : `${memDir}/${name}`;
      const attr = workspaceFs.stat(fullMem);
      if (attr && attr.type === "dir") {
        walk(fullMem);
      } else {
        entries.push({
          workspacePath: `${WORKSPACE_ROOT}${fullMem}`,
          relativePath: fullMem.slice(1),
          size: attr ? Number(attr.size || 0) : 0,
        });
      }
    }
  };
  walk("/");
  return entries;
}

function broadcastWorkspaceChanged(reason) {
  self.postMessage({
    type: "vm:workspace-changed",
    reason,
    files: listWorkspaceTree(),
  });
}

async function bootVm() {
  const support = typeof checkSupport === "function" ? checkSupport() : { ok: true };
  if (support && support.ok === false) {
    const reasons = Array.isArray(support.reasons)
      ? support.reasons.join("; ")
      : "WebAssembly JSPI (WebAssembly.Suspending) is required for unkernel.";
    throw new Error(reasons);
  }

  if (vm) {
    try {
      await vm.stop();
    } catch {
      // ignore stop errors on reboot
    }
    vm = null;
  }

  workspaceFs = new MemoryFs(createInitialWorkspaceTree());
  workspaceFs.onChange((change) => {
    broadcastWorkspaceChanged(`guest:${change.type}:${change.path}`);
  });

  const launchAppCmd = createLaunchAppCommand(workspaceFs, (event) => {
    self.postMessage({
      type: "vm:launch-app",
      slug: event.slug,
      title: event.title,
      path: event.path,
      bytes: event.bytes,
      html: event.html,
      source: event.source,
    });
    broadcastWorkspaceChanged(`launch-app:${event.slug}`);
  });

  const t0 = performance.now();
  vm = await createKernel({
    kernel: bundledKernelUrl,
    memoryMiB: 112,
    mounts: {
      [WORKSPACE_ROOT]: workspaceFs,
    },
    commands: {
      "launch-app": launchAppCmd,
    },
  });
  bootDurationMs = Math.round(performance.now() - t0);

  const unameRes = await vm.exec("uname", ["-sr"], { timeout: 15000 });
  kernelBanner = String(unameRes.stdout || "Linux 7.x").trim();

  return {
    uname: kernelBanner,
    bootMs: bootDurationMs,
    memoryMiB: 112,
    network: "none (offline)",
    files: listWorkspaceTree(),
  };
}

function readWorkspaceFile(rawPath) {
  if (!workspaceFs) throw new Error("Linux VM is not booted yet.");
  const checked = normalizeWorkspacePath(rawPath);
  if (!checked.ok || !checked.relativePath || !checked.workspacePath) {
    throw new Error(`${checked.code}: ${checked.reason}`);
  }
  const memPath = `/${checked.relativePath}`;
  if (!workspaceFs.exists(memPath)) {
    throw new Error(`File not found: ${checked.workspacePath}`);
  }
  const content = workspaceFs.readText(memPath);
  const bytes = new TextEncoder().encode(content).byteLength;
  return { path: checked.workspacePath, content, bytes };
}

function writeWorkspaceFile(rawPath, content) {
  if (!workspaceFs) throw new Error("Linux VM is not booted yet.");
  const checked = normalizeWorkspacePath(rawPath);
  if (!checked.ok || !checked.relativePath || !checked.workspacePath) {
    throw new Error(`${checked.code}: ${checked.reason}`);
  }
  const text = String(content ?? "");
  workspaceFs.writeFile(`/${checked.relativePath}`, text);
  const bytes = new TextEncoder().encode(text).byteLength;
  broadcastWorkspaceChanged(`host:write:${checked.workspacePath}`);
  return { path: checked.workspacePath, bytes };
}

function listWorkspaceDir(rawDir) {
  if (!workspaceFs) throw new Error("Linux VM is not booted yet.");
  const checked = normalizeWorkspacePath(rawDir || WORKSPACE_ROOT, { allowRoot: true });
  if (!checked.ok || !checked.workspacePath) {
    throw new Error(`${checked.code}: ${checked.reason}`);
  }
  const memDir = checked.relativePath ? `/${checked.relativePath}` : "/";
  if (!workspaceFs.exists(memDir)) {
    throw new Error(`Directory not found: ${checked.workspacePath}`);
  }
  const entries = workspaceFs.list(memDir).slice().sort();
  return { dir: checked.workspacePath, entries };
}

async function execAllowlistedCommand(command, args) {
  if (!vm) throw new Error("Linux VM is not booted yet.");
  const checked = validateVmExecRequest(command, args);
  if (!checked.ok || !checked.command || !checked.args) {
    throw new Error(`${checked.code}: ${checked.reason}`);
  }
  const t0 = performance.now();
  const res = await vm.exec(checked.command, checked.args, {
    cwd: WORKSPACE_ROOT,
    timeout: 15000,
  });
  const durationMs = Math.max(1, Math.round(performance.now() - t0));
  return {
    stdout: String(res.stdout ?? ""),
    stderr: String(res.stderr ?? ""),
    exitCode: Number(res.exitCode ?? 0),
    durationMs,
  };
}

async function runGuestLaunchApp({ slug, title, html }) {
  if (!vm) throw new Error("Linux VM is not booted yet.");
  const t0 = performance.now();
  let res;
  if (typeof html === "string" && html.length > 0) {
    res = await vm.exec("/run/kw/bin/launch-app", [slug, title || slug], {
      cwd: WORKSPACE_ROOT,
      input: html,
      timeout: 15000,
    });
  } else {
    res = await vm.exec(
      "/run/kw/bin/launch-app",
      ["--file", `/workspace/apps/${slug}.html`, title || slug],
      {
        cwd: WORKSPACE_ROOT,
        timeout: 15000,
      }
    );
  }
  const durationMs = Math.max(1, Math.round(performance.now() - t0));
  return {
    stdout: String(res.stdout ?? ""),
    stderr: String(res.stderr ?? ""),
    exitCode: Number(res.exitCode ?? 0),
    durationMs,
  };
}

self.addEventListener("message", async (event) => {
  const msg = event.data;
  if (!msg || typeof msg !== "object" || typeof msg.id !== "string") return;
  const { id, type, payload } = msg;

  try {
    let result;
    if (type === "boot") {
      result = await bootVm();
    } else if (type === "readFile") {
      result = readWorkspaceFile(payload?.path);
    } else if (type === "writeFile") {
      result = writeWorkspaceFile(payload?.path, payload?.content);
    } else if (type === "listFiles") {
      result = listWorkspaceDir(payload?.dir);
    } else if (type === "listTree") {
      result = { files: listWorkspaceTree() };
    } else if (type === "exec") {
      result = await execAllowlistedCommand(payload?.command, payload?.args || []);
    } else if (type === "guestLaunchApp") {
      result = await runGuestLaunchApp(payload || {});
    } else if (type === "resetWorkspace") {
      if (!workspaceFs) throw new Error("Linux VM is not booted yet.");
      const tree = createInitialWorkspaceTree();
      workspaceFs.writeFile("/metrics.csv", tree["metrics.csv"]);
      workspaceFs.writeFile("/TODO.md", tree["TODO.md"]);
      workspaceFs.writeFile("/app.log", tree["app.log"]);
      for (const [name, body] of Object.entries(tree.apps)) {
        workspaceFs.writeFile(`/apps/${name}`, String(body));
      }
      broadcastWorkspaceChanged("host:reset");
      result = { ok: true, files: listWorkspaceTree() };
    } else {
      throw new Error(`Unknown worker action: ${type}`);
    }
    self.postMessage({ id, ok: true, result });
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
});
