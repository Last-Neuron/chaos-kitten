#!/usr/bin/env node
// Captures marketing screenshots of a Chaos Kitten HTML report with Playwright.
//
//   NODE_PATH=$(npm root -g) node scripts/capture-report.mjs --report path/to/chaos-kitten-report.html
//
// Writes public/screenshots/report-overview.webp (first viewport, 1440x900 @2x)
// and public/screenshots/report-finding.webp (the first finding, expanded).
// The release refresh (lab -> scan --demo -> screenshots) is tracked in README.md.
import { mkdirSync } from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { argValue, loadPlaywright, root, saveWebp } from "./screenshot-lib.mjs";

const report = argValue("report", process.env.REPORT);
if (!report) {
  console.error("usage: node scripts/capture-report.mjs --report <report.html> [--theme dark|light] [--out dir]");
  process.exit(2);
}
const theme = argValue("theme", "dark");
const outDir = path.resolve(root, argValue("out", "public/screenshots"));
mkdirSync(outDir, { recursive: true });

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
  await saveWebp(converter, await page.screenshot({ type: "png" }), path.join(outDir, "report-overview.webp"));

  // The finding detail is captured at a narrower width so its text stays
  // legible when the image is shown in a half-width column on the site.
  await page.setViewportSize({ width: 1024, height: 900 });
  const finding = page.locator(".finding").first();
  if (await finding.count()) {
    await finding.evaluate((element) => {
      if (element instanceof HTMLDetailsElement) element.open = true;
    });
    await page.waitForTimeout(200);
    const box = await finding.boundingBox();
    if (box) {
      const height = Math.min(box.height, 820);
      await page.setViewportSize({ width: 1024, height: Math.ceil(box.y + height + 40) });
      const clip = { x: Math.max(box.x - 12, 0), y: box.y - 6, width: box.width + 24, height: height + 12 };
      await saveWebp(converter, await page.screenshot({ type: "png", clip }), path.join(outDir, "report-finding.webp"));
    }
  }
} finally {
  await browser.close();
}
