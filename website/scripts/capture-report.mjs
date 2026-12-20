#!/usr/bin/env node
// Captures marketing screenshots of a Chaos Kitten HTML report with Playwright.
//
//   NODE_PATH=$(npm root -g) node scripts/capture-report.mjs --report path/to/chaos-kitten-report.html \
//     [--theme dark|light] [--finding finding-1=report-finding] [--finding finding-13=report-finding-mcp] [--out dir]
//
// Writes, for the dark theme (light adds a "-light" suffix to every name):
//   report-overview.webp   the first viewport, 1440x900 @2x
//   <name>.webp            one file per --finding <element id>=<name>: that finding,
//                          expanded, at 1024 px wide @2x. Default: the first finding
//                          as report-finding.webp.
// The release refresh (lab -> scan --demo -> screenshots) is described in README.md.
import { mkdirSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { argValue, loadPlaywright, root, saveWebp } from "./screenshot-lib.mjs";

const report = argValue("report", process.env.REPORT);
if (!report) {
  console.error(
    "usage: node scripts/capture-report.mjs --report <report.html> [--theme dark|light] [--finding <id>=<name>]... [--out dir]",
  );
  process.exit(2);
}
const theme = argValue("theme", "dark");
if (theme !== "dark" && theme !== "light") {
  console.error(`--theme must be dark or light, got ${theme}`);
  process.exit(2);
}
const suffix = theme === "light" ? "-light" : "";
const outDir = path.resolve(root, argValue("out", "public/screenshots"));
mkdirSync(outDir, { recursive: true });

/** --finding finding-13=report-finding-mcp (repeatable); default: the first finding. */
function findingTargets() {
  const argv = process.argv.slice(2);
  const targets = [];
  argv.forEach((arg, index) => {
    if (arg !== "--finding") return;
    const [id, name] = (argv[index + 1] ?? "").split("=");
    if (!id || !name) {
      console.error(`--finding expects <element id>=<file name>, got ${argv[index + 1]}`);
      process.exit(2);
    }
    targets.push({ selector: `#${id}`, name });
  });
  return targets.length > 0 ? targets : [{ selector: ".finding >> nth=0", name: "report-finding" }];
}

const { chromium } = loadPlaywright("capture-report.mjs");
const browser = await chromium.launch();
try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    colorScheme: theme,
    reducedMotion: "reduce",
  });
  // A blank page does the PNG -> WebP encoding (the report's own CSP may forbid it).
  const converter = await context.newPage();
  const page = await context.newPage();
  await page.goto(pathToFileURL(path.resolve(report)).href, { waitUntil: "load" });
  await page.evaluate((value) => document.documentElement.setAttribute("data-theme", value), theme);
  await page.waitForTimeout(300);
  await saveWebp(converter, await page.screenshot({ type: "png" }), path.join(outDir, `report-overview${suffix}.webp`));

  // Findings are captured at a narrower width so their text stays legible
  // when the image is shown in a half-width column on the site. Sticky and
  // fixed bars (header, filters) would cover the finding, so they are
  // un-stuck first, and the clip is taken in page coordinates.
  await page.setViewportSize({ width: 1024, height: 900 });
  await page.evaluate(() => {
    for (const element of document.querySelectorAll("body *")) {
      const { position } = getComputedStyle(element);
      if (position === "sticky" || position === "fixed") element.style.position = "static";
    }
  });
  for (const { selector, name } of findingTargets()) {
    const finding = page.locator(selector).first();
    if (!(await finding.count())) {
      console.error(`[screenshots] no finding matches ${selector}; skipped ${name}`);
      continue;
    }
    await finding.evaluate((element) => {
      if (element instanceof HTMLDetailsElement) element.open = true;
    });
    await page.waitForTimeout(200);
    const box = await finding.evaluate((element) => {
      const rect = element.getBoundingClientRect();
      return { x: rect.left + window.scrollX, y: rect.top + window.scrollY, width: rect.width, height: rect.height };
    });
    const height = Math.min(box.height, 820);
    const clip = { x: Math.max(box.x - 12, 0), y: Math.max(box.y - 6, 0), width: box.width + 24, height: height + 12 };
    const png = await page.screenshot({ type: "png", fullPage: true, clip });
    await saveWebp(converter, png, path.join(outDir, `${name}${suffix}.webp`));
    await finding.evaluate((element) => {
      if (element instanceof HTMLDetailsElement) element.open = false;
    });
  }
} finally {
  await browser.close();
}
