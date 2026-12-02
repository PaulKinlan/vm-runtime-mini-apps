import {
  BLUEPRINT_APPS,
  HOSTILE_PROBE_APP,
  createMiniAppHostBroker,
  extractHtmlFromLlmOutput,
  matchPromptToBlueprint,
  validateAppSlug,
} from "/lib/mini-app-host.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const isEmbedMode = new URLSearchParams(window.location.search).get("embed") === "1";
if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

if (window.parent !== window || isEmbedMode) {
  let lastPostedHeight = 0;
  let heightRaf = 0;
  const postHeight = () => {
    heightRaf = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (Math.abs(height - lastPostedHeight) >= 4) {
      lastPostedHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };
  const scheduleHeightPost = () => {
    if (!heightRaf) {
      heightRaf = window.requestAnimationFrame(postHeight);
    }
  };
  if (typeof ResizeObserver === "function" && document.body) {
    const observer = new ResizeObserver(scheduleHeightPost);
    observer.observe(document.body);
  }
  window.addEventListener("load", scheduleHeightPost);
  scheduleHeightPost();
}

const TOOL_EXAMPLE_ARGS = {
  get_revenue_summary: { region: "Europe" },
  highlight_top_product: {},
  list_todos: {},
  add_todo_item: { task: "Verify WebMCP round-trip from Room" },
  filter_logs: { severity: "ERROR" },
  hash_workspace_file: { path: "/workspace/metrics.csv" },
  run_attack_suite: {},
  inspect_workspace: {},
};

const MINI_APP_SYSTEM_PROMPT = [
  "Generate a single self-contained HTML5 mini-app (inline <style> and inline <script>, zero external URLs or CDN links).",
  "Available globals inside the opaque sandbox:",
  "- await window.vmBridge.readFile('/workspace/...') -> { path, content, bytes }",
  "- await window.vmBridge.writeFile('/workspace/...', text) -> { path, bytes }",
  "- await window.vmBridge.listFiles('/workspace') -> { dir, entries }",
  "- await window.vmBridge.exec(cmd, args) where cmd is one of awk, grep, sha256sum, wc, sort, head",
  "- document.modelContext.registerTool({ name, description, inputSchema, execute })",
  "- window.voicebox.sendMessage(text)",
  "Workspace files available: /workspace/metrics.csv, /workspace/TODO.md, /workspace/app.log.",
  "Return ONLY the complete HTML document.",
].join("\n");

const dom = {
  vmStatusPill: document.getElementById("vm-status-pill"),
  originStatusPill: document.getElementById("origin-status-pill"),
  llmStatusPill: document.getElementById("llm-status-pill"),
  guestLaunchBtn: document.getElementById("guest-launch-btn"),
  launchHostileBtn: document.getElementById("launch-hostile-btn"),
  blueprintBtns: Array.from(document.querySelectorAll(".blueprint-card")),
  promptForm: document.getElementById("prompt-form"),
  promptInput: document.getElementById("prompt-input"),
  llmProvider: document.getElementById("llm-provider"),
  ollamaModelWrap: document.getElementById("ollama-model-wrap"),
  ollamaModel: document.getElementById("ollama-model"),
  voiceBtn: document.getElementById("voice-btn"),
  promptSubmitBtn: document.getElementById("prompt-submit-btn"),
  roomFeedback: document.getElementById("room-feedback"),
  clearTranscriptBtn: document.getElementById("clear-transcript-btn"),
  roomTranscript: document.getElementById("room-transcript"),
  activeAppLabel: document.getElementById("active-app-label"),
  sandboxOriginPill: document.getElementById("sandbox-origin-pill"),
  miniAppFrame: document.getElementById("mini-app-frame"),
  codeEditor: document.getElementById("code-editor"),
  applyCodeBtn: document.getElementById("apply-code-btn"),
  applyViaShellBtn: document.getElementById("apply-via-shell-btn"),
  webmcpCountPill: document.getElementById("webmcp-count-pill"),
  webmcpToolList: document.getElementById("webmcp-tool-list"),
  webmcpInvokeForm: document.getElementById("webmcp-invoke-form"),
  webmcpToolSelect: document.getElementById("webmcp-tool-select"),
  webmcpArgs: document.getElementById("webmcp-args"),
  webmcpOutput: document.getElementById("webmcp-output"),
  refreshWorkspaceBtn: document.getElementById("refresh-workspace-btn"),
  resetWorkspaceBtn: document.getElementById("reset-workspace-btn"),
  workspaceFiles: document.getElementById("workspace-files"),
  workspacePreviewLabel: document.getElementById("workspace-preview-label"),
  workspacePreviewCode: document.getElementById("workspace-preview-code"),
  auditCountPill: document.getElementById("audit-count-pill"),
  clearAuditBtn: document.getElementById("clear-audit-btn"),
  auditTbody: document.getElementById("audit-tbody"),
};

const state = {
  worker: null,
  workerSeq: 0,
  workerPending: new Map(),
  vmReady: false,
  mountSeq: 0,
  pendingMount: null,
  activeBroker: null,
  activeApp: { slug: "csv-revenue", title: "CSV Revenue Chart & AWK Summary", html: "" },
  workspaceFiles: [],
  selectedPreviewPath: "/workspace/metrics.csv",
  auditLog: [],
  recognition: null,
  listening: false,
  portAuthorityLoaded: false,
};

function clearNode(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

function setPill(el, text, kind) {
  if (!el) return;
  el.textContent = text;
  el.className = `pill pill-${kind}`;
}

function addTranscript(tag, text) {
  if (!dom.roomTranscript) return;
  const li = document.createElement("li");
  li.className = "transcript-item";
  const tagEl = document.createElement("span");
  tagEl.className = "transcript-tag";
  tagEl.textContent = `[${tag}]`;
  const msgEl = document.createElement("span");
  msgEl.textContent = text;
  li.appendChild(tagEl);
  li.appendChild(msgEl);
  dom.roomTranscript.prepend(li);
  while (dom.roomTranscript.children.length > 30) {
    dom.roomTranscript.removeChild(dom.roomTranscript.lastChild);
  }
}

function appendAudit(entry) {
  state.auditLog.unshift(entry);
  if (state.auditLog.length > 80) state.auditLog.pop();
  renderAuditTable();
}

function renderAuditTable() {
  if (!dom.auditTbody) return;
  clearNode(dom.auditTbody);
  setPill(dom.auditCountPill, `${state.auditLog.length} events`, "neutral");
  if (state.auditLog.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.textContent = "No MessagePort events recorded yet.";
    tr.appendChild(td);
    dom.auditTbody.appendChild(tr);
    return;
  }
  for (const row of state.auditLog) {
    const tr = document.createElement("tr");
    const cells = [row.time, row.decision, row.op, row.target, row.detail];
    cells.forEach((val, idx) => {
      const td = document.createElement("td");
      td.textContent = String(val ?? "");
      if (idx === 1) {
        td.className = row.decision === "ALLOW" ? "decision-allow" : "decision-deny";
      }
      tr.appendChild(td);
    });
    dom.auditTbody.appendChild(tr);
  }
}

function renderWebMcpTools() {
  const tools = state.activeBroker ? state.activeBroker.getRegisteredTools() : [];
  setPill(dom.webmcpCountPill, `${tools.length} tool${tools.length === 1 ? "" : "s"}`, tools.length ? "ok" : "neutral");

  clearNode(dom.webmcpToolList);
  clearNode(dom.webmcpToolSelect);

  if (tools.length === 0) {
    const empty = document.createElement("p");
    empty.className = "panel-sub";
    empty.textContent = "Waiting for mounted mini-app to call document.modelContext.registerTool()…";
    dom.webmcpToolList.appendChild(empty);
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "(no registered tools)";
    dom.webmcpToolSelect.appendChild(opt);
    return;
  }

  for (const tool of tools) {
    const card = document.createElement("div");
    card.className = "tool-card";
    const head = document.createElement("div");
    head.className = "tool-card-head";
    const nameEl = document.createElement("span");
    nameEl.className = "tool-name";
    nameEl.textContent = tool.name;
    const quickBtn = document.createElement("button");
    quickBtn.type = "button";
    quickBtn.className = "ghost-btn";
    quickBtn.textContent = "Run";
    quickBtn.addEventListener("click", () => {
      dom.webmcpToolSelect.value = tool.name;
      updateExampleArgsForTool(tool.name);
      invokeSelectedTool();
    });
    head.appendChild(nameEl);
    head.appendChild(quickBtn);

    const desc = document.createElement("div");
    desc.className = "tool-desc";
    desc.textContent = tool.description || "Registered via MessagePort WebMCP bridge.";
    card.appendChild(head);
    card.appendChild(desc);
    dom.webmcpToolList.appendChild(card);

    const opt = document.createElement("option");
    opt.value = tool.name;
    opt.textContent = tool.name;
    dom.webmcpToolSelect.appendChild(opt);
  }

  updateExampleArgsForTool(tools[0].name);
}

function updateExampleArgsForTool(toolName) {
  const example = Object.prototype.hasOwnProperty.call(TOOL_EXAMPLE_ARGS, toolName)
    ? TOOL_EXAMPLE_ARGS[toolName]
    : {};
  dom.webmcpArgs.value = JSON.stringify(example, null, 2);
}

function callWorker(type, payload = {}) {
  if (!state.worker) {
    return Promise.reject(new Error("Linux VM worker is not started."));
  }
  const id = `w_${++state.workerSeq}`;
  return new Promise((resolve, reject) => {
    state.workerPending.set(id, { resolve, reject });
    state.worker.postMessage({ id, type, payload });
  });
}

const vmClient = {
  readFile: (workspacePath) => callWorker("readFile", { path: workspacePath }),
  writeFile: (workspacePath, content) => callWorker("writeFile", { path: workspacePath, content }),
  listFiles: (workspaceDir) => callWorker("listFiles", { dir: workspaceDir }),
  exec: (command, args) => callWorker("exec", { command, args }),
};

function renderWorkspaceFiles() {
  clearNode(dom.workspaceFiles);
  for (const file of state.workspaceFiles) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "file-chip" + (state.selectedPreviewPath === file.workspacePath ? " active" : "");
    btn.textContent = `${file.relativePath} (${file.size}B)`;
    btn.addEventListener("click", () => {
      state.selectedPreviewPath = file.workspacePath;
      renderWorkspaceFiles();
      previewWorkspaceFile(file.workspacePath);
    });
    dom.workspaceFiles.appendChild(btn);
  }
}

async function previewWorkspaceFile(workspacePath) {
  if (!state.vmReady) return;
  try {
    const res = await vmClient.readFile(workspacePath);
    dom.workspacePreviewLabel.textContent = `${res.path} (${res.bytes} bytes in 9p MemoryFs)`;
    const lang = workspacePath.endsWith(".html") ? "html" : workspacePath.endsWith(".json") ? "json" : "auto";
    highlightElement(dom.workspacePreviewCode, res.content, lang);
  } catch (err) {
    dom.workspacePreviewLabel.textContent = workspacePath;
    highlightElement(dom.workspacePreviewCode, String(err && err.message ? err.message : err), "auto");
  }
}

function highlightActiveBlueprintButton(slug) {
  for (const btn of dom.blueprintBtns) {
    btn.classList.toggle("active", btn.getAttribute("data-slug") === slug);
  }
}

function mountMiniApp({ slug, title, html, source = "room" }) {
  if (state.activeBroker) {
    state.activeBroker.dispose();
    state.activeBroker = null;
  }
  renderWebMcpTools();

  const mountId = `m${++state.mountSeq}`;
  state.activeApp = { slug, title, html };
  state.pendingMount = { mountId, slug, title, html };

  dom.activeAppLabel.textContent = `${title} (/workspace/apps/${slug}.html · mounted via ${source})`;
  dom.codeEditor.value = html;
  setPill(dom.sandboxOriginPill, "origin: booting…", "warn");
  setPill(dom.originStatusPill, `Sandbox: ${slug}`, "warn");
  highlightActiveBlueprintButton(slug);

  dom.miniAppFrame.setAttribute("src", `/sandbox/mini-app?mount=${encodeURIComponent(mountId)}`);
}

window.addEventListener("message", (event) => {
  if (!dom.miniAppFrame || event.source !== dom.miniAppFrame.contentWindow) return;
  const data = event.data;
  if (!data || typeof data !== "object" || data.type !== "mini-app:ready") return;
  if (!state.pendingMount || data.mountId !== state.pendingMount.mountId) return;

  const { mountId, slug, title, html } = state.pendingMount;
  state.pendingMount = null;

  const channel = new MessageChannel();
  state.activeBroker = createMiniAppHostBroker({
    port: channel.port1,
    appId: slug,
    vmClient,
    onMounted({ origin }) {
      const isOpaque = origin === "null";
      setPill(dom.sandboxOriginPill, `origin: ${origin}`, isOpaque ? "ok" : "danger");
      setPill(dom.originStatusPill, `Sandbox: origin=${origin}`, isOpaque ? "ok" : "danger");
    },
    onToolRegister() {
      renderWebMcpTools();
    },
    onVoiceMessage(text) {
      addTranscript(`mini-app:${slug}`, text);
    },
    onAudit(entry) {
      appendAudit(entry);
    },
  });

  dom.miniAppFrame.contentWindow.postMessage(
    { type: "mini-app:init", mountId, appId: slug, title, html },
    "*",
    [channel.port2]
  );
});

async function invokeSelectedTool() {
  const toolName = dom.webmcpToolSelect.value;
  if (!toolName || !state.activeBroker) return;
  let parsedArgs = {};
  try {
    const raw = dom.webmcpArgs.value.trim();
    parsedArgs = raw ? JSON.parse(raw) : {};
  } catch (err) {
    highlightElement(dom.webmcpOutput, `Invalid JSON arguments: ${err instanceof Error ? err.message : err}`, "auto");
    return;
  }

  highlightElement(dom.webmcpOutput, `Calling ${toolName}(${JSON.stringify(parsedArgs)})…`, "auto");
  try {
    const result = await state.activeBroker.invokeTool(toolName, parsedArgs);
    highlightElement(dom.webmcpOutput, JSON.stringify(result, null, 2), "json");
    addTranscript("webmcp", `Called ${toolName}() -> OK`);
    if (state.selectedPreviewPath) {
      previewWorkspaceFile(state.selectedPreviewPath);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    highlightElement(dom.webmcpOutput, JSON.stringify({ ok: false, error: message }, null, 2), "json");
    addTranscript("webmcp", `Tool ${toolName}() error: ${message}`);
  }
}

async function generateHtmlWithOptionalModel(promptText, provider) {
  if (provider === "blueprint") {
    return matchPromptToBlueprint(promptText);
  }

  if (provider === "chrome-ai") {
    const lm = globalThis.LanguageModel;
    if (!lm || typeof lm.create !== "function") {
      throw new Error("Chrome Built-in LanguageModel API is unavailable in this browser.");
    }
    const session = await lm.create({ systemPrompt: MINI_APP_SYSTEM_PROMPT });
    try {
      const raw = await session.prompt(promptText);
      const extracted = extractHtmlFromLlmOutput(raw);
      if (!extracted.ok || !extracted.html) throw new Error(extracted.reason);
      return { slug: "chrome-ai-app", title: promptText.slice(0, 48), html: extracted.html, matchedBlueprint: "chrome-ai" };
    } finally {
      if (typeof session.destroy === "function") session.destroy();
    }
  }

  if (provider === "port-authority") {
    if (!state.portAuthorityLoaded) {
      await new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "https://llmchannel.dev/router.js";
        script.onload = resolve;
        script.onerror = () => reject(new Error("Could not load https://llmchannel.dev/router.js"));
        document.head.appendChild(script);
      });
      state.portAuthorityLoaded = true;
    }
    const router = globalThis.llmChannel || globalThis.LLMChannel;
    if (!router || typeof router.complete !== "function") {
      throw new Error("Port Authority router loaded but no active provider session is configured.");
    }
    const res = await router.complete({
      system: MINI_APP_SYSTEM_PROMPT,
      prompt: promptText,
    });
    const raw = typeof res === "string" ? res : String(res?.text ?? res?.content ?? "");
    const extracted = extractHtmlFromLlmOutput(raw);
    if (!extracted.ok || !extracted.html) throw new Error(extracted.reason);
    return { slug: "router-mini-app", title: promptText.slice(0, 48), html: extracted.html, matchedBlueprint: "port-authority" };
  }

  if (provider === "ollama") {
    const model = (dom.ollamaModel.value || "qwen2.5-coder:7b").trim();
    const res = await fetch("http://localhost:11434/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model,
        system: MINI_APP_SYSTEM_PROMPT,
        prompt: promptText,
        stream: false,
      }),
    });
    if (!res.ok) {
      throw new Error(`Ollama returned HTTP ${res.status}`);
    }
    const data = await res.json();
    const extracted = extractHtmlFromLlmOutput(String(data.response || ""));
    if (!extracted.ok || !extracted.html) throw new Error(extracted.reason);
    return { slug: "ollama-mini-app", title: promptText.slice(0, 48), html: extracted.html, matchedBlueprint: "ollama" };
  }

  return matchPromptToBlueprint(promptText);
}

async function launchViaGuestCommand(slug, title, html = "") {
  if (!state.vmReady) return;
  const res = await callWorker("guestLaunchApp", { slug, title, html });
  addTranscript("linux-vm", `/run/kw/bin/launch-app ${slug} -> exit ${res.exitCode} (${res.durationMs}ms)`);
  appendAudit({
    time: new Date().toISOString().slice(11, 19),
    appId: slug,
    op: "vm:host-cmd",
    target: `/run/kw/bin/launch-app ${slug}`,
    decision: res.exitCode === 0 ? "ALLOW" : "DENY",
    detail: (res.stdout || res.stderr || "").trim().slice(0, 90),
  });
}

function setupSpeechRecognition() {
  const SpeechRec = globalThis.SpeechRecognition || globalThis.webkitSpeechRecognition;
  if (!SpeechRec) {
    dom.voiceBtn.textContent = "Web Speech Unavailable";
    dom.voiceBtn.disabled = true;
    return;
  }
  const rec = new SpeechRec();
  rec.lang = "en-US";
  rec.interimResults = false;
  rec.maxAlternatives = 1;
  rec.addEventListener("result", (ev) => {
    const transcript = ev.results?.[0]?.[0]?.transcript || "";
    if (transcript) {
      dom.promptInput.value = transcript;
      addTranscript("voice", transcript);
      dom.roomFeedback.textContent = `Heard: "${transcript}"`;
      dom.promptForm.requestSubmit();
    }
  });
  rec.addEventListener("error", (ev) => {
    state.listening = false;
    dom.voiceBtn.textContent = "Speak Prompt (Web Speech)";
    dom.roomFeedback.textContent = `Speech recognition error: ${ev.error || "unavailable"}`;
  });
  rec.addEventListener("end", () => {
    state.listening = false;
    dom.voiceBtn.textContent = "Speak Prompt (Web Speech)";
  });
  state.recognition = rec;

  dom.voiceBtn.addEventListener("click", () => {
    if (!state.recognition) return;
    if (state.listening) {
      state.recognition.stop();
      return;
    }
    state.listening = true;
    dom.voiceBtn.textContent = "Listening… (Click to Stop)";
    dom.roomFeedback.textContent = "Listening for voice prompt…";
    state.recognition.start();
  });
}

function wireEvents() {
  dom.llmProvider.addEventListener("change", () => {
    const val = dom.llmProvider.value;
    dom.ollamaModelWrap.hidden = val !== "ollama";
    const labels = {
      blueprint: "Generator: Instant Blueprints",
      "chrome-ai": "Generator: Chrome LanguageModel",
      "port-authority": "Generator: Port Authority Router",
      ollama: "Generator: Local Ollama",
    };
    setPill(dom.llmStatusPill, labels[val] || "Generator: Blueprints", "ok");
  });

  for (const btn of dom.blueprintBtns) {
    btn.addEventListener("click", async () => {
      const slug = btn.getAttribute("data-slug");
      const bp = BLUEPRINT_APPS.find((b) => b.slug === slug);
      if (!bp) return;
      dom.roomFeedback.textContent = `Launching ${bp.title} via Linux /run/kw/bin/launch-app…`;
      if (state.vmReady) {
        await launchViaGuestCommand(bp.slug, bp.title);
      } else {
        mountMiniApp({ slug: bp.slug, title: bp.title, html: bp.html, source: "instant-blueprint" });
      }
      dom.roomFeedback.textContent = `Mounted ${bp.title}.`;
    });
  }

  dom.guestLaunchBtn.addEventListener("click", async () => {
    const nextIdx = (BLUEPRINT_APPS.findIndex((b) => b.slug === state.activeApp.slug) + 1) % BLUEPRINT_APPS.length;
    const bp = BLUEPRINT_APPS[nextIdx];
    dom.roomFeedback.textContent = `Running /run/kw/bin/launch-app --file /workspace/apps/${bp.slug}.html…`;
    await launchViaGuestCommand(bp.slug, bp.title);
    dom.roomFeedback.textContent = `Linux guest launched ${bp.slug}.`;
  });

  dom.launchHostileBtn.addEventListener("click", () => {
    addTranscript("security", "Mounting Hostile Runtime App Attack Probe inside opaque iframe…");
    mountMiniApp({
      slug: HOSTILE_PROBE_APP.slug,
      title: HOSTILE_PROBE_APP.title,
      html: HOSTILE_PROBE_APP.html,
      source: "hostile-attack-probe",
    });
    dom.roomFeedback.textContent = "Hostile probe mounted; inspect 3 containment verdicts & audit log.";
  });

  dom.promptForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const promptText = dom.promptInput.value.trim();
    if (!promptText) {
      dom.roomFeedback.textContent = "Enter a prompt or click one of the 3 instant blueprint apps.";
      return;
    }
    const provider = dom.llmProvider.value;
    addTranscript("prompt", promptText);
    dom.roomFeedback.textContent = `Generating mini-app (${provider})…`;
    dom.promptSubmitBtn.disabled = true;

    try {
      const generated = await generateHtmlWithOptionalModel(promptText, provider);
      const slugCheck = validateAppSlug(generated.slug);
      const safeSlug = slugCheck.ok && slugCheck.slug ? slugCheck.slug : "custom-app";
      if (state.vmReady) {
        await launchViaGuestCommand(safeSlug, generated.title, generated.html);
      } else {
        mountMiniApp({ slug: safeSlug, title: generated.title, html: generated.html, source: provider });
      }
      dom.roomFeedback.textContent = `Mounted "${generated.title}" (${generated.matchedBlueprint}).`;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      addTranscript("generator", `${provider} unavailable (${message}); falling back to Instant Blueprints.`);
      const fallback = matchPromptToBlueprint(promptText);
      if (state.vmReady) {
        await launchViaGuestCommand(fallback.slug, fallback.title, fallback.html);
      } else {
        mountMiniApp({ slug: fallback.slug, title: fallback.title, html: fallback.html, source: "fallback-blueprint" });
      }
      dom.roomFeedback.textContent = `Fallback mounted "${fallback.title}" (${message}).`;
    } finally {
      dom.promptSubmitBtn.disabled = false;
    }
  });

  dom.applyCodeBtn.addEventListener("click", async () => {
    const editedHtml = dom.codeEditor.value;
    const slug = state.activeApp.slug || "custom-app";
    const title = state.activeApp.title || slug;
    if (state.vmReady) {
      await vmClient.writeFile(`/workspace/apps/${slug}.html`, editedHtml);
      addTranscript("editor", `Saved edited /workspace/apps/${slug}.html (${editedHtml.length} chars)`);
    }
    mountMiniApp({ slug, title, html: editedHtml, source: "live-code-editor" });
    dom.roomFeedback.textContent = `Re-mounted edited ${slug} in a fresh opaque iframe.`;
  });

  dom.applyViaShellBtn.addEventListener("click", async () => {
    const editedHtml = dom.codeEditor.value;
    const slug = state.activeApp.slug || "custom-app";
    const title = state.activeApp.title || slug;
    await launchViaGuestCommand(slug, title, editedHtml);
    dom.roomFeedback.textContent = `Piped edited HTML into /run/kw/bin/launch-app ${slug}.`;
  });

  dom.webmcpToolSelect.addEventListener("change", () => {
    updateExampleArgsForTool(dom.webmcpToolSelect.value);
  });

  dom.webmcpInvokeForm.addEventListener("submit", (e) => {
    e.preventDefault();
    invokeSelectedTool();
  });

  dom.refreshWorkspaceBtn.addEventListener("click", async () => {
    if (!state.vmReady) return;
    const tree = await callWorker("listTree");
    state.workspaceFiles = tree.files || [];
    renderWorkspaceFiles();
    if (state.selectedPreviewPath) previewWorkspaceFile(state.selectedPreviewPath);
  });

  dom.resetWorkspaceBtn.addEventListener("click", async () => {
    if (!state.vmReady) return;
    const res = await callWorker("resetWorkspace");
    state.workspaceFiles = res.files || [];
    renderWorkspaceFiles();
    previewWorkspaceFile(state.selectedPreviewPath);
    addTranscript("linux-vm", "Reset /workspace files to initial defaults.");
  });

  dom.clearTranscriptBtn.addEventListener("click", () => {
    clearNode(dom.roomTranscript);
  });

  dom.clearAuditBtn.addEventListener("click", () => {
    state.auditLog = [];
    renderAuditTable();
  });
}

async function bootDaemonWorker() {
  setPill(dom.vmStatusPill, "VM: Booting Linux 7.x…", "warn");
  const worker = new Worker("/daemon-worker.js", { type: "module" });
  state.worker = worker;

  worker.addEventListener("message", (event) => {
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (typeof msg.id === "string" && state.workerPending.has(msg.id)) {
      const pending = state.workerPending.get(msg.id);
      state.workerPending.delete(msg.id);
      if (msg.ok) pending.resolve(msg.result);
      else pending.reject(new Error(msg.error || "Worker error"));
      return;
    }

    if (msg.type === "vm:workspace-changed") {
      state.workspaceFiles = msg.files || [];
      renderWorkspaceFiles();
      if (state.selectedPreviewPath) {
        previewWorkspaceFile(state.selectedPreviewPath);
      }
      return;
    }

    if (msg.type === "vm:launch-app") {
      addTranscript("launch-app", `Guest command mounted ${msg.path} (${msg.bytes} bytes)`);
      mountMiniApp({
        slug: msg.slug,
        title: msg.title,
        html: msg.html,
        source: msg.source || "vm-host-command",
      });
    }
  });

  worker.addEventListener("error", (ev) => {
    setPill(dom.vmStatusPill, "VM: Worker error", "danger");
    addTranscript("linux-vm", `Worker error: ${ev.message || "failed to start"}`);
  });

  try {
    const boot = await callWorker("boot");
    state.vmReady = true;
    state.workspaceFiles = boot.files || [];
    setPill(dom.vmStatusPill, `VM: ${boot.uname} (${boot.bootMs}ms · offline)`, "ok");
    addTranscript("linux-vm", `Booted ${boot.uname} in ${boot.bootMs}ms (${boot.memoryMiB} MiB, net=none)`);
    renderWorkspaceFiles();
    await previewWorkspaceFile("/workspace/metrics.csv");
    await launchViaGuestCommand(BLUEPRINT_APPS[0].slug, BLUEPRINT_APPS[0].title);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    setPill(dom.vmStatusPill, "VM: JSPI Required", "danger");
    dom.activeAppLabel.textContent = `Unkernel Linux VM requires WebAssembly JSPI (Chrome/Edge 137+, Firefox 153+, Safari 27+): ${message}`;
    addTranscript("linux-vm", `Boot halted: ${message}`);
    highlightElement(dom.workspacePreviewCode, `VM boot unavailable in this browser: ${message}`, "auto");
  }
}

renderAuditTable();
renderWebMcpTools();
setupSpeechRecognition();
wireEvents();
bootDaemonWorker();
