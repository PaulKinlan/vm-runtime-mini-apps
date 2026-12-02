const UNKERNEL_VERSION = "0.3.0-261202-b033dc7";

export const MAIN_CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval' https://llmchannel.dev",
  "worker-src 'self' blob:",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "frame-src 'self' https://llmchannel.dev",
  "connect-src 'self' http://localhost:11434 http://127.0.0.1:11434",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

export const SANDBOX_MINI_APP_CSP = [
  "default-src 'none'",
  "script-src 'unsafe-inline'",
  "style-src 'unsafe-inline'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

function applyMainSecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), geolocation=(), microphone=(self)");
  if (isHtml) {
    headers.set("Content-Security-Policy", MAIN_CSP_HEADER);
  }
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET"
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  applyMainSecurityHeaders(headers, false);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}

export function renderSandboxMiniAppHtml(mountId = ""): string {
  const safeMountId = mountId.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 32);
  return [
    "<!DOCTYPE html>",
    '<html lang="en">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1.0">',
    `  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none';">`,
    "  <title>Opaque Mini-App Sandbox</title>",
    "  <style>",
    "    :root { color-scheme: light dark; }",
    "    body { margin: 0; padding: 14px; font-family: system-ui, -apple-system, sans-serif; font-size: 14px; background: #faf8f4; color: #161614; }",
    "    @media (prefers-color-scheme: dark) { body { background: #1c1a17; color: #eae5dc; } }",
    "    .boot-note { font-family: ui-monospace, Menlo, monospace; font-size: 12px; opacity: 0.8; }",
    "  </style>",
    "</head>",
    `<body data-mount-id="${safeMountId}">`,
    '  <p class="boot-note">Waiting for scoped MessagePort &amp; mini-app document…</p>',
    "  <script>",
    "  (function () {",
    '    const mountId = document.body.getAttribute("data-mount-id") || "";',
    "    let hostPort = null;",
    "    let rpcSeq = 0;",
    "    const pendingRpc = new Map();",
    "    const registeredTools = new Map();",
    "    let mounted = false;",
    "",
    "    function callHost(method, params) {",
    "      if (!hostPort) return Promise.reject(new Error('MessagePort is not attached'));",
    "      const id = 'rpc_' + (++rpcSeq);",
    "      return new Promise(function (resolve, reject) {",
    "        pendingRpc.set(id, { resolve: resolve, reject: reject });",
    "        hostPort.postMessage({ type: 'rpc:req', id: id, method: method, params: params });",
    "      });",
    "    }",
    "",
    "    function installSdk(port) {",
    "      hostPort = port;",
    "      window.vmBridge = Object.freeze({",
    "        readFile: function (path) { return callHost('readFile', { path: path }); },",
    "        writeFile: function (path, content) { return callHost('writeFile', { path: path, content: content }); },",
    "        listFiles: function (dir) { return callHost('listFiles', { dir: dir || '/workspace' }); },",
    "        exec: function (command, args) { return callHost('exec', { command: command, args: Array.isArray(args) ? args : [] }); }",
    "      });",
    "      window.voicebox = Object.freeze({",
    "        sendMessage: function (text) {",
    "          if (hostPort) hostPort.postMessage({ type: 'voicebox:message', text: String(text || '') });",
    "        }",
    "      });",
    "      const modelContext = {",
    "        registerTool: function (tool) {",
    "          if (!tool || typeof tool.name !== 'string' || typeof tool.execute !== 'function') {",
    "            throw new Error('registerTool requires { name, description, inputSchema, execute }');",
    "          }",
    "          registeredTools.set(tool.name, tool);",
    "          if (hostPort) {",
    "            hostPort.postMessage({",
    "              type: 'webmcp:register',",
    "              tool: {",
    "                name: tool.name,",
    "                description: String(tool.description || ''),",
    "                inputSchema: tool.inputSchema || { type: 'object', properties: {} }",
    "              }",
    "            });",
    "          }",
    "        }",
    "      };",
    "      try {",
    "        Object.defineProperty(document, 'modelContext', { value: modelContext, configurable: true });",
    "      } catch (_e) {",
    "        document.modelContext = modelContext;",
    "      }",
    "",
    "      port.addEventListener('message', async function (ev) {",
    "        const msg = ev.data;",
    "        if (!msg || typeof msg !== 'object') return;",
    "        if (msg.type === 'rpc:res' && typeof msg.id === 'string') {",
    "          const p = pendingRpc.get(msg.id);",
    "          if (!p) return;",
    "          pendingRpc.delete(msg.id);",
    "          if (msg.ok) p.resolve(msg.result);",
    "          else {",
    "            const errObj = msg.error || {};",
    "            const err = new Error((errObj.code ? errObj.code + ': ' : '') + (errObj.message || 'Bridge denied request'));",
    "            p.reject(err);",
    "          }",
    "          return;",
    "        }",
    "        if (msg.type === 'webmcp:invoke' && typeof msg.callId === 'string') {",
    "          const tool = registeredTools.get(msg.name);",
    "          if (!tool) {",
    "            port.postMessage({ type: 'webmcp:result', callId: msg.callId, ok: false, error: 'Unknown tool: ' + msg.name });",
    "            return;",
    "          }",
    "          try {",
    "            const result = await tool.execute(msg.args || {});",
    "            port.postMessage({ type: 'webmcp:result', callId: msg.callId, ok: true, result: result });",
    "          } catch (err) {",
    "            port.postMessage({ type: 'webmcp:result', callId: msg.callId, ok: false, error: err && err.message ? err.message : String(err) });",
    "          }",
    "        }",
    "      });",
    "      port.start();",
    "    }",
    "",
    "    function mountHtml(htmlText, appId) {",
    "      const parser = new DOMParser();",
    "      const parsed = parser.parseFromString(String(htmlText || ''), 'text/html');",
    "      const scripts = [];",
    "      for (const st of parsed.querySelectorAll('style')) {",
    "        const nextStyle = document.createElement('style');",
    "        nextStyle.textContent = st.textContent || '';",
    "        document.head.appendChild(nextStyle);",
    "      }",
    "      for (const sc of parsed.querySelectorAll('script')) {",
    "        if (!sc.getAttribute('src') && sc.textContent) {",
    "          scripts.push(sc.textContent);",
    "        }",
    "        sc.remove();",
    "      }",
    "      for (const st of parsed.body.querySelectorAll('style')) {",
    "        st.remove();",
    "      }",
    "      while (document.body.firstChild) document.body.removeChild(document.body.firstChild);",
    "      for (const child of Array.from(parsed.body.childNodes)) {",
    "        document.body.appendChild(document.importNode(child, true));",
    "      }",
    "      for (const code of scripts) {",
    "        const s = document.createElement('script');",
    "        s.textContent = code;",
    "        document.body.appendChild(s);",
    "      }",
    "      if (hostPort) {",
    "        hostPort.postMessage({ type: 'mini-app:mounted', appId: appId || 'unknown', origin: window.origin });",
    "      }",
    "    }",
    "",
    "    window.addEventListener('message', function (ev) {",
    "      if (mounted) return;",
    "      const data = ev.data;",
    "      if (!data || data.type !== 'mini-app:init') return;",
    "      const port = ev.ports && ev.ports[0];",
    "      if (!port) return;",
    "      mounted = true;",
    "      installSdk(port);",
    "      mountHtml(data.html, data.appId);",
    "    });",
    "",
    "    window.parent.postMessage({ type: 'mini-app:ready', mountId: mountId, origin: window.origin }, '*');",
    "  })();",
    "  </script>",
    "</body>",
    "</html>",
  ].join("\n");
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const { pathname } = url;

      if (pathname === "/" || pathname === "/index.html") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405, { Allow: "GET, HEAD" });
        }
        const assetRequest = new Request(new URL("/index.html", url.origin).toString(), {
          method: request.method,
          headers: request.headers,
        });
        const assetResponse = await env.ASSETS.fetch(assetRequest);
        const headers = new Headers(assetResponse.headers);
        headers.set("Cache-Control", "no-cache");
        applyMainSecurityHeaders(headers, true);
        return new Response(request.method === "HEAD" ? null : assetResponse.body, {
          status: assetResponse.status,
          statusText: assetResponse.statusText,
          headers,
        });
      }

      if (pathname === "/sandbox/mini-app") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405, { Allow: "GET, HEAD" });
        }
        const mountId = url.searchParams.get("mount") || "";
        const headers = new Headers({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "Content-Security-Policy": SANDBOX_MINI_APP_CSP,
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        });
        return new Response(
          request.method === "HEAD" ? null : renderSandboxMiniAppHtml(mountId),
          { status: 200, headers }
        );
      }

      if (pathname === "/api/info") {
        if (request.method !== "GET" && request.method !== "HEAD") {
          return jsonResponse({ ok: false, error: "Method not allowed" }, 405, { Allow: "GET, HEAD" });
        }
        const cfInfo = request.cf as { colo?: string } | undefined;
        return jsonResponse(
          {
            ok: true,
            app: "vm-runtime-mini-apps",
            unkernelVersion: UNKERNEL_VERSION,
            wasmAsset: `/vendor/unkernel/${UNKERNEL_VERSION}/unkernel.wasm`,
            allowlistedCommands: ["awk", "grep", "sha256sum", "wc", "sort", "head"],
            colo: cfInfo?.colo ?? "local-dev",
          },
          200,
          {},
          request.method
        );
      }

      if (pathname.startsWith("/api/")) {
        return jsonResponse({ ok: false, error: "Unknown API endpoint", path: pathname }, 404, {}, request.method);
      }

      const assetResponse = await env.ASSETS.fetch(request);
      const headers = new Headers(assetResponse.headers);
      applyMainSecurityHeaders(headers, false);
      if (
        pathname === "/styles.css" ||
        pathname === "/app.js" ||
        pathname === "/daemon-worker.js" ||
        (pathname.startsWith("/lib/") && pathname.endsWith(".js"))
      ) {
        headers.set("Cache-Control", "no-cache");
      }
      return new Response(request.method === "HEAD" ? null : assetResponse.body, {
        status: assetResponse.status,
        statusText: assetResponse.statusText,
        headers,
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          message: "unhandled worker error",
          error: error instanceof Error ? error.message : String(error),
        })
      );
      return jsonResponse({ ok: false, error: "Internal server error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;
