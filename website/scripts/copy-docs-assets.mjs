#!/usr/bin/env node
// Copies the images that the repository docs reference (../docs/**/*.{png,...})
// into public/docs-assets/, preserving their path relative to docs/, so the
// Markdown renderer can rewrite `![](assets/x.png)` to `/docs-assets/assets/x.png`.
// Excluded folders (docs/internal, docs/reviews, ...) are never copied.
// Missing ../docs is not an error: the site then renders a placeholder.
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const config = JSON.parse(readFileSync(path.join(root, "docs.config.json"), "utf8"));
const docsDir = path.resolve(root, config.docsDir);
const outDir = path.join(root, "public", config.assetsRoute.replace(/^\//, ""));
const extensions = new Set(config.assetExtensions);
const excludeDirs = new Set(config.excludeDirs);

rmSync(outDir, { recursive: true, force: true });

if (!existsSync(docsDir)) {
  console.log(`[docs-assets] ${path.relative(root, docsDir)} not found; skipping.`);
  process.exit(0);
}

let copied = 0;
function walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!excludeDirs.has(entry.name)) walk(full);
    } else if (entry.isFile() && extensions.has(path.extname(entry.name).toLowerCase())) {
      const target = path.join(outDir, path.relative(docsDir, full));
      mkdirSync(path.dirname(target), { recursive: true });
      cpSync(full, target);
      copied += 1;
    }
  }
}
walk(docsDir);
console.log(`[docs-assets] copied ${copied} image(s) to ${path.relative(root, outDir)}/`);
