import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const UNKERNEL_VERSION = "0.3.0-261202-b033dc7";
const srcDir = path.join(root, "node_modules", "unkernel", "dist");
const destDir = path.join(root, "public", "vendor", "unkernel", UNKERNEL_VERSION);

const FILES_TO_COPY = [
  "web.mjs",
  "unkernel.wasm",
  path.join("_chunks", "core.mjs"),
  path.join("_chunks", "rolldown-runtime.mjs"),
];

fs.mkdirSync(path.join(destDir, "_chunks"), { recursive: true });

for (const relPath of FILES_TO_COPY) {
  const from = path.join(srcDir, relPath);
  const to = path.join(destDir, relPath);
  if (!fs.existsSync(from)) {
    throw new Error(`Missing unkernel artifact: ${from}`);
  }
  fs.mkdirSync(path.dirname(to), { recursive: true });
  fs.copyFileSync(from, to);
}

console.log(
  `Copied ${FILES_TO_COPY.length} unkernel ${UNKERNEL_VERSION} assets to public/vendor/unkernel/${UNKERNEL_VERSION}/`
);
