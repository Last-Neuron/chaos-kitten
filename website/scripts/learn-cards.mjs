#!/usr/bin/env node
// Renders one 1200x630 share card per guide (public/og/learn/<slug>.jpg) with
// Playwright. Dev-only; re-run after changing a guide's `heading`:
//
//   NODE_PATH=$(npm root -g) node scripts/learn-cards.mjs
import { mkdirSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

import { parse } from "yaml";

import { loadPlaywright, root } from "./screenshot-lib.mjs";

const { chromium } = loadPlaywright("learn-cards.mjs");
const source = path.join(root, "content", "learn");
const target = path.join(root, "public", "og", "learn");
mkdirSync(target, { recursive: true });

const font = readFileSync(path.join(root, "node_modules/@fontsource-variable/urbanist/files/urbanist-latin-wght-normal.woff2")).toString("base64");
const kitten = readFileSync(path.join(root, "public/brand/mark.svg")).toString("base64");
const escapeHtml = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;");

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  for (const file of readdirSync(source).filter((name) => name.endsWith(".md"))) {
    const { heading } = parse(/^---\r?\n([\s\S]*?)\r?\n---/.exec(readFileSync(path.join(source, file), "utf8"))[1]);
    await page.setContent(`<!doctype html><style>
      @font-face{font-family:U;src:url(data:font/woff2;base64,${font});font-weight:100 900}
      body{margin:0;width:1200px;height:630px;box-sizing:border-box;padding:72px 80px;display:flex;flex-direction:column;justify-content:space-between;
        font-family:U;color:#1c2233;background:radial-gradient(700px at 0 0,#c4d5ff,transparent),radial-gradient(540px at 72% 0,#cdeedd,transparent),radial-gradient(580px at 100% 100%,#ffd9bf,transparent),#e9edf3}
      .brand{display:flex;align-items:center;gap:18px;font-size:34px;font-weight:650}
      .brand img{width:76px;height:76px}
      h1{margin:0;font-size:${heading.length > 52 ? 72 : 84}px;line-height:1.04;letter-spacing:-.03em;font-weight:680;text-wrap:balance}
      p{margin:0;font-size:28px;font-weight:500;color:#4a5368}
    </style><div class="brand"><img src="data:image/svg+xml;base64,${kitten}" alt="">Chaos Kitten</div>
    <h1>${escapeHtml(heading)}</h1><p>Free, open-source security testing for APIs, MCP servers and AI endpoints</p>`);
    await page.evaluate(() => document.fonts.ready);
    const out = path.join(target, file.replace(/\.md$/, ".jpg"));
    await page.screenshot({ path: out, type: "jpeg", quality: 88 });
    console.log(`[learn] ${path.relative(root, out)} ${(statSync(out).size / 1024).toFixed(0)} KB`);
  }
} finally {
  await browser.close();
}
