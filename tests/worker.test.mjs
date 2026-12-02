import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker, { MAIN_CSP_HEADER, SANDBOX_MINI_APP_CSP } from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createMockEnv() {
  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          return new Response("<!DOCTYPE html><html><title>Test</title></html>", {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        if (url.pathname === "/styles.css") {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (url.pathname.endsWith(".js")) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
  };
}

describe("Cloudflare Worker CSP, routing, and asset hygiene", () => {
  it("serves / with strict main CSP, no X-Frame-Options, and Cache-Control: no-cache", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://vm-runtime-mini-apps.kinlan-test.workers.dev/"),
      env
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Content-Security-Policy"), MAIN_CSP_HEADER);
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.match(res.headers.get("Permissions-Policy") || "", /microphone=\(self\)/);
  });

  it("serves /sandbox/mini-app with opaque default-deny CSP and MessagePort SDK shim", async () => {
    const env = createMockEnv();
    const res = await worker.fetch(
      new Request("https://vm-runtime-mini-apps.kinlan-test.workers.dev/sandbox/mini-app?mount=m1"),
      env
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Content-Security-Policy"), SANDBOX_MINI_APP_CSP);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.match(SANDBOX_MINI_APP_CSP, /default-src 'none'/);
    assert.match(SANDBOX_MINI_APP_CSP, /connect-src 'none'/);
    const body = await res.text();
    assert.match(body, /window\.vmBridge/);
    assert.match(body, /modelContext/);
    assert.match(body, /registerTool/);
  });

  it("serves /api/info and sets no-cache on static JS/CSS routes while keeping /vendor/* out of run_worker_first", async () => {
    const env = createMockEnv();
    const infoRes = await worker.fetch(
      new Request("https://vm-runtime-mini-apps.kinlan-test.workers.dev/api/info"),
      env
    );
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.ok, true);
    assert.equal(info.unkernelVersion, "0.3.0-261202-b033dc7");

    for (const assetPath of [
      "/styles.css",
      "/app.js",
      "/daemon-worker.js",
      "/lib/mini-app-host.js",
      "/lib/syntax-highlight.js",
    ]) {
      const res = await worker.fetch(
        new Request(`https://vm-runtime-mini-apps.kinlan-test.workers.dev${assetPath}`),
        env
      );
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("Cache-Control"), "no-cache");
      assert.equal(res.headers.get("X-Frame-Options"), null);
    }

    const wranglerCfg = JSON.parse(fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8"));
    const rwf = wranglerCfg.assets?.run_worker_first || [];
    for (const required of ["/", "/index.html", "/styles.css", "/app.js", "/*.js", "/lib/*", "/sandbox/*", "/api/*"]) {
      assert.ok(rwf.includes(required), `run_worker_first missing ${required}`);
    }
    assert.equal(rwf.some((p) => p.startsWith("/vendor")), false, "/vendor/* must stay out of run_worker_first");

    const headersFile = fs.readFileSync(path.join(root, "public/_headers"), "utf8");
    assert.match(headersFile, /\/vendor\/unkernel\/\*/);
    assert.match(headersFile, /max-age=31536000, immutable/);
    assert.match(headersFile, /X-Content-Type-Options: nosniff/);
  });

  it("enforces vendor build artifacts, strict HTML/CSS/JS hygiene, and zero anthropomorphism", () => {
    for (const rel of [
      "public/vendor/unkernel/0.3.0-261202-b033dc7/web.mjs",
      "public/vendor/unkernel/0.3.0-261202-b033dc7/unkernel.wasm",
      "public/vendor/unkernel/0.3.0-261202-b033dc7/_chunks/core.mjs",
      "public/vendor/unkernel/0.3.0-261202-b033dc7/_chunks/rolldown-runtime.mjs",
    ]) {
      assert.equal(fs.existsSync(path.join(root, rel)), true, `Missing copied unkernel artifact: ${rel}`);
    }

    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
    const workerJs = fs.readFileSync(path.join(root, "public/daemon-worker.js"), "utf8");
    const hostJs = fs.readFileSync(path.join(root, "public/lib/mini-app-host.js"), "utf8");
    const tsWorker = fs.readFileSync(path.join(root, "src/worker.ts"), "utf8");
    const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
    const lockfile = fs.readFileSync(path.join(root, "package-lock.json"), "utf8");

    assert.equal(lockfile.includes("airlock-proxy"), false, "package-lock.json must not reference airlock-proxy");

    // Host page security hygiene
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "index.html must not contain inline on*= handlers");
    assert.equal(/\sstyle\s*=/i.test(html), false, "index.html must not contain inline style= attributes");
    assert.equal(/<script(?![^>]*\bsrc=)/i.test(html), false, "index.html must not contain inline <script>");
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new Function|\bsetInterval\s*\(/.test(appJs), false, "app.js must be free of innerHTML, eval, and setInterval");
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new Function/.test(workerJs), false);

    // CSS hygiene
    assert.equal(/overflow-wrap\s*:\s*anywhere/i.test(css), false, "CSS must not use overflow-wrap: anywhere");
    assert.equal(/word-break\s*:\s*break-all/i.test(css), false, "CSS must not use word-break: break-all");
    assert.match(css, /th\s*\{[^}]*white-space:\s*nowrap/);
    assert.match(css, /\.table-wrap\s*\{/);
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);
    assert.match(css, /#1c1a17/);
    assert.match(css, /\[data-embed="1"\]/);

    // Embed & glossary structure
    assert.match(appJs, /ResizeObserver/);
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(html, /<details class="glossary-panel">/);

    // Tone check: zero anthropomorphism across the entire project
    const anthropomorphism = /\b(thinks|believes|knows|understands|wants|learns|remembers)\b/i;
    for (const [label, content] of [
      ["public/index.html", html],
      ["public/app.js", appJs],
      ["public/daemon-worker.js", workerJs],
      ["public/lib/mini-app-host.js", hostJs],
      ["src/worker.ts", tsWorker],
      ["README.md", readme],
    ]) {
      assert.equal(anthropomorphism.test(content), false, `Anthropomorphic word found in ${label}`);
    }
  });
});
