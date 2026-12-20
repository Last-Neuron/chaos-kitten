#!/usr/bin/env node
// Renders the 1200x630 social card (src/app/opengraph-image.png + twitter-image.png)
// from an HTML template with Playwright. Dev-only; re-run after changing the
// tagline, logo or report screenshot:
//
//   NODE_PATH=$(npm root -g) node scripts/og-image.mjs
//
// The PNGs are committed; Next.js serves them through the metadata file
// conventions, so the static export needs no runtime image generation.
import { copyFileSync, mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const fileUrl = (relative) => pathToFileURL(path.join(root, relative)).href;

let playwright;
try {
  playwright = require("playwright");
} catch {
  console.error("Playwright is not installed. Try: NODE_PATH=$(npm root -g) node scripts/og-image.mjs");
  process.exit(2);
}

const html = `<!doctype html>
<html><head><meta charset="utf-8"><style>
@font-face { font-family: Inter; src: url("${fileUrl("node_modules/@fontsource-variable/inter/files/inter-latin-wght-normal.woff2")}") format("woff2"); font-weight: 100 900; }
@font-face { font-family: JBM; src: url("${fileUrl("node_modules/@fontsource-variable/jetbrains-mono/files/jetbrains-mono-latin-wght-normal.woff2")}") format("woff2"); font-weight: 100 800; }
* { box-sizing: border-box; margin: 0; }
body { width: 1200px; height: 630px; overflow: hidden; background: #0c0a12; font-family: Inter, sans-serif; color: #ece9f5; position: relative; }
.glow { position: absolute; inset: 0; background:
  radial-gradient(55% 70% at 12% 0%, rgba(168,85,247,.32), transparent 70%),
  radial-gradient(45% 60% at 95% 100%, rgba(249,115,22,.16), transparent 70%); }
.grid { position: absolute; inset: 0; background-image:
  linear-gradient(to right, rgba(255,255,255,.04) 1px, transparent 1px),
  linear-gradient(to bottom, rgba(255,255,255,.04) 1px, transparent 1px);
  background-size: 44px 44px; -webkit-mask-image: radial-gradient(ellipse 80% 80% at 30% 20%, #000 30%, transparent 100%); }
.content { position: absolute; left: 72px; top: 64px; width: 640px; }
.brand { display: flex; align-items: center; gap: 16px; font-weight: 650; font-size: 30px; letter-spacing: -0.01em; }
.brand img { width: 64px; height: 64px; }
h1 { text-wrap: balance; margin-top: 44px; font-size: 62px; line-height: 1.05; font-weight: 680; letter-spacing: -0.035em; }
.grad { background: linear-gradient(110deg, #c084fc 0%, #e879f9 50%, #fb923c 100%); -webkit-background-clip: text; background-clip: text; color: transparent; }
p { margin-top: 26px; font-size: 24px; line-height: 1.45; color: #b3adc7; }
.chips { position: absolute; left: 72px; bottom: 60px; display: flex; gap: 12px; }
.chip { border: 1px solid #353046; background: rgba(20,18,28,.8); border-radius: 999px; padding: 9px 18px; font-size: 17px; color: #d6d1e6; font-weight: 500; }
.url { position: absolute; right: 64px; bottom: 66px; font-family: JBM, monospace; font-size: 18px; color: #8a84a0; }
.shot { position: absolute; left: 760px; top: 92px; width: 720px; border-radius: 18px; overflow: hidden; border: 1px solid #353046;
  box-shadow: 0 40px 80px -20px rgba(0,0,0,.8), 0 0 0 1px rgba(255,255,255,.03); transform: rotate(-4deg); transform-origin: top left; }
.shot .bar { height: 30px; background: #1b1825; border-bottom: 1px solid #262233; display: flex; gap: 7px; align-items: center; padding-left: 14px; }
.shot .bar i { width: 10px; height: 10px; border-radius: 50%; background: #353046; display: block; }
.shot img { display: block; width: 100%; }
.fade { position: absolute; right: 0; top: 0; bottom: 0; width: 160px; background: linear-gradient(to right, transparent, #0c0a12 85%); }
</style></head><body>
<div class="glow"></div><div class="grid"></div>
<div class="shot"><div class="bar"><i></i><i></i><i></i></div><img src="${fileUrl("public/screenshots/report-overview.webp")}"></div>
<div class="fade"></div>
<div class="content">
  <div class="brand"><img src="${fileUrl("public/brand/logo-256.webp")}">Chaos Kitten</div>
  <h1>The open-source security scanner <span class="grad">for the agentic era.</span></h1>
  <p>For REST and GraphQL APIs, MCP servers and LLM endpoints. Gates agent pull requests in CI, runs inside coding agents.</p>
</div>
<div class="chips"><span class="chip">OWASP API &amp; LLM Top 10</span><span class="chip">SARIF for CI</span><span class="chip">MCP server</span><span class="chip">MIT</span></div>
</body></html>`;

const ALT =
  "Chaos Kitten, the open-source security scanner for the agentic era: REST and GraphQL APIs, MCP servers and LLM endpoints, shown next to its HTML report of the bundled lab.";

const tmp = mkdtempSync(path.join(os.tmpdir(), "ck-og-"));
const browser = await playwright.chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  const template = path.join(tmp, "og.html");
  writeFileSync(template, html);
  await page.goto(pathToFileURL(template).href, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  const target = path.join(root, "src/app/opengraph-image.png");
  await page.screenshot({ path: target, type: "png" });
  copyFileSync(target, path.join(root, "src/app/twitter-image.png"));
  writeFileSync(path.join(root, "src/app/opengraph-image.alt.txt"), ALT);
  writeFileSync(path.join(root, "src/app/twitter-image.alt.txt"), ALT);
  console.log(`[og] src/app/opengraph-image.png ${(statSync(target).size / 1024).toFixed(0)} KB (+ twitter-image.png)`);
} finally {
  await browser.close();
  rmSync(tmp, { recursive: true, force: true });
}
