#!/usr/bin/env node
// Renders the light pictures of the root README into docs/assets/readme/ with
// Playwright. Dev-only; run it on a fresh report of the demo lab:
//
//   NODE_PATH=$(npm root -g) node scripts/readme-images.mjs --report path/to/chaos-kitten-report.html
//
// The pictures of findings are the real report, cropped. Everything they show is
// also said in the README's text.
import { mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { argValue, loadPlaywright, root, saveWebp } from "./screenshot-lib.mjs";

const report = argValue("report", process.env.REPORT);
if (!report) {
  console.error("usage: node scripts/readme-images.mjs --report <report.html>");
  process.exit(2);
}
const outDir = path.resolve(root, "../docs/assets/readme");
mkdirSync(outDir, { recursive: true });

const file = (name) => readFileSync(path.join(root, name)).toString("base64");
const font = file("node_modules/@fontsource-variable/urbanist/files/urbanist-latin-wght-normal.woff2");
const dataUrl = (png) => `data:image/png;base64,${png.toString("base64")}`;

// Icons: Lucide (ISC), the set the website uses.
const ICONS = {
  spec: '<path d="M16 18l6-6-6-6M8 6l-6 6 6 6"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75"/>',
  plug: '<path d="M12 22v-5M9 8V2M15 8V2M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8z"/>',
  agent: '<path d="M4 17l6-6-6-6M12 19h8"/>',
};
const CARDS = [
  ["card-openapi", "#b5d3f5", ICONS.spec, "Scan an API", "from its OpenAPI spec"],
  ["card-bola", "#b4e2cb", ICONS.users, "Test for BOLA", "with two users, in CI"],
  ["card-mcp", "#f5e198", ICONS.plug, "Scan an MCP server", "for poisoned and unsafe tools"],
  ["card-agent", "#f9c0a4", ICONS.agent, "Run it from your agent", "Claude Code, Cursor, VS Code"],
];

const base = `@font-face{font-family:U;src:url(data:font/woff2;base64,${font});font-weight:100 900}
  *{box-sizing:border-box}body{margin:0;background:transparent;font-family:U;color:#1c2233}`;
const mesh = `radial-gradient(520px at 0 0,#c4d5ff,transparent),radial-gradient(420px at 74% -6%,#cdeedd,transparent),
  radial-gradient(520px at 104% 108%,#ffd9bf,transparent),#e9edf3`;

const { chromium } = loadPlaywright("readme-images.mjs");
const browser = await chromium.launch();
try {
  const context = await browser.newContext({ deviceScaleFactor: 2, colorScheme: "light", reducedMotion: "reduce" });
  const converter = await context.newPage();
  const page = await context.newPage();
  const canvas = await context.newPage();

  /** Screenshot `#shot` of a small page, keeping its rounded corners transparent. */
  async function render(name, css, html) {
    await canvas.setViewportSize({ width: 900, height: 900 });
    await canvas.setContent(`<!doctype html><style>${base}${css}</style>${html}`);
    await canvas.evaluate(() => document.fonts.ready);
    const png = await canvas.locator("#shot").screenshot({ omitBackground: true });
    await saveWebp(converter, png, path.join(outDir, `${name}.webp`));
  }

  for (const [name, color, icon, title, line] of CARDS) {
    await render(
      name,
      `#shot{width:424px;height:132px;border-radius:28px;background:${color};padding:0 28px;display:flex;align-items:center;gap:20px}
       i{flex:none;width:64px;height:64px;border-radius:20px;background:#fffc;display:grid;place-items:center}
       svg{width:32px;height:32px;fill:none;stroke:#1c2233;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
       b{display:block;font-size:28px;line-height:1.1;font-weight:680;letter-spacing:-.02em}span{display:block;margin-top:6px;font-size:20px;font-weight:550;color:#1c2233cc}`,
      `<div id="shot"><i><svg viewBox="0 0 24 24">${icon}</svg></i><div><b>${title}</b><span>${line}</span></div></div>`,
    );
  }

  /** A picture of the product on the site's light backdrop, the width of the banner. */
  const framed = (name, png, height) =>
    render(
      name,
      `#shot{width:860px;padding:28px 28px 0;border-radius:28px;overflow:hidden;background:${mesh}}
       div div{height:${height}px;border-radius:18px 18px 0 0;overflow:hidden;background:#fff;box-shadow:0 0 0 1px #1c223314,0 24px 48px -20px #1c223359}
       img{display:block;width:100%}`,
      `<div id="shot"><div><img src="${dataUrl(png)}" alt=""></div></div>`,
    );

  await page.setViewportSize({ width: 1200, height: 900 });
  await page.goto(pathToFileURL(path.resolve(report)).href);
  await page.evaluate(() => document.fonts.ready);
  await framed("report", await page.screenshot(), 480);

  // Findings are found by rule, so a new check never shifts the pictures.
  await page.setViewportSize({ width: 900, height: 1200 });
  await page.evaluate(() => {
    for (const element of document.querySelectorAll("body *")) {
      if (["sticky", "fixed"].includes(getComputedStyle(element).position)) element.style.position = "static";
    }
  });
  for (const [name, title, height] of [
    ["finding-bola", "Broken object level authorization (cross-user access)", 430],
    ["finding-mcp", "carries hidden instructions for the model", 430],
  ]) {
    const card = page.locator(".finding").filter({ hasText: title }).first();
    await card.evaluate((element) => element.setAttribute("open", ""));
    await framed(name, await card.screenshot(), height);
  }
} finally {
  await browser.close();
}
