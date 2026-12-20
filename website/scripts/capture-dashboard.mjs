#!/usr/bin/env node
// Captures the dashboard overview from its static demo build.
//
//   npm run build && npx serve@14 out -l 4173        (or any static server for out/)
//   NODE_PATH=$(npm root -g) node scripts/capture-dashboard.mjs --url http://127.0.0.1:4173/demo/
//
// Writes public/screenshots/dashboard.webp (1440x900 @2x). The home page shows
// it in the "Local dashboard" section when the file exists.
import { mkdirSync } from "node:fs";
import path from "node:path";

import { argValue, loadPlaywright, root, saveWebp } from "./screenshot-lib.mjs";

const url = argValue("url", "http://127.0.0.1:4173/demo/");
const outDir = path.resolve(root, argValue("out", "public/screenshots"));
mkdirSync(outDir, { recursive: true });

const { chromium } = loadPlaywright("capture-dashboard.mjs");
const browser = await chromium.launch();
try {
  const context = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 2,
    colorScheme: "dark",
    reducedMotion: "reduce",
  });
  await context.addInitScript(() => localStorage.setItem("chaos-kitten.theme", "dark"));
  const converter = await context.newPage();
  const page = await context.newPage();
  await page.goto(url, { waitUntil: "networkidle" });
  // Hide the "Live demo — mock data" banner so the shot shows the product UI.
  const dismiss = page.locator('button[aria-label*="ismiss" i], button[aria-label*="close" i]').first();
  if (await dismiss.count()) await dismiss.click().catch(() => undefined);
  await page.waitForTimeout(1200);
  await saveWebp(converter, await page.screenshot({ type: "png" }), path.join(outDir, "dashboard.webp"));
} finally {
  await browser.close();
}
