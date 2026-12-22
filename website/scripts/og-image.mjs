#!/usr/bin/env node
// Renders the 1200x630 social card (src/app/opengraph-image.png + twitter-image.png)
// from docs/assets/brand/social.svg with Playwright. Dev-only; re-run after changing
// that drawing:
//
//   NODE_PATH=$(npm root -g) node scripts/og-image.mjs
//
// The PNGs are committed; Next.js serves them through the metadata file
// conventions, so the static export needs no runtime image generation. Their alt
// text is in the .alt.txt files next to them and in src/lib/metadata.ts.
import { copyFileSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

import { loadPlaywright, root } from "./screenshot-lib.mjs";

const { chromium } = loadPlaywright("og-image.mjs");
const drawing = readFileSync(path.resolve(root, "../docs/assets/brand/social.svg"), "utf8");
const target = path.join(root, "src/app/opengraph-image.png");

const browser = await chromium.launch();
try {
  const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, deviceScaleFactor: 1 });
  // The drawing is 2:1, the card a little taller: fill it and trim the sides evenly.
  const svg = drawing.replace("<svg ", '<svg width="1200" height="630" preserveAspectRatio="xMidYMid slice" ');
  await page.setContent(`<!doctype html><style>body{margin:0}svg{display:block}</style>${svg}`);
  await page.screenshot({ path: target, type: "png" });
  copyFileSync(target, path.join(root, "src/app/twitter-image.png"));
  console.log(`[og] src/app/opengraph-image.png ${(statSync(target).size / 1024).toFixed(0)} KB (+ twitter-image.png)`);
} finally {
  await browser.close();
}
