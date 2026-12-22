#!/usr/bin/env node
/**
 * Capture product screenshots of the mock demo build with Playwright.
 *
 *   npm run build:demo
 *   npx serve dist-demo   (or any static server; the demo works under any sub-path)
 *   node scripts/screenshots.mjs --url http://127.0.0.1:4173/ --out ./shots [--light] [--banner]
 *
 * Playwright is not a dashboard dependency: install it globally or with
 * `npm i -D playwright && npx playwright install chromium`.
 */
import { mkdir } from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import process from "node:process";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] && !args[i + 1].startsWith("--") ? args[i + 1] : fallback;
};
const flag = (name) => args.includes(`--${name}`);

const base = opt("url", "http://127.0.0.1:4173/").replace(/#.*$/, "");
const out = path.resolve(opt("out", "./shots"));
const theme = flag("light") ? "light" : "dark";
const width = Number(opt("width", "1440"));
const height = Number(opt("height", "900"));

let chromium;
try {
  ({ chromium } = await import("playwright"));
} catch {
  try {
    // CommonJS resolution also honours NODE_PATH (globally installed Playwright).
    ({ chromium } = createRequire(import.meta.url)("playwright"));
  } catch {
    console.error("Playwright is not installed: npm i -D playwright && npx playwright install chromium");
    process.exit(2);
  }
}

await mkdir(out, { recursive: true });
const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 1, colorScheme: theme, reducedMotion: "reduce" });
await context.addInitScript(
  ({ theme, banner }) => {
    localStorage.setItem("chaos-kitten.theme", theme);
    if (!banner) sessionStorage.setItem("chaos-kitten.demo-banner-dismissed", "1");
  },
  { theme, banner: flag("banner") },
);
const page = await context.newPage();
const problems = [];
page.on("console", (m) => {
  if (m.type() === "error") problems.push(m.text());
});
page.on("pageerror", (e) => problems.push(String(e)));

const go = async (route) => {
  await page.goto(`${base}#${route}`);
  await page.waitForLoadState("networkidle");
};
const shot = async (name, { fullPage = false } = {}) => {
  const file = path.join(out, `${name}${theme === "light" ? "-light" : ""}.png`);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 0) problems.push(`${name}: the page scrolls sideways by ${overflow}px at ${width}px`);
  await page.screenshot({ path: file, fullPage });
  console.log("saved", file);
};

// Overview (the running demo scan streams for ~30 s; give it a moment).
await go("/");
await page.getByRole("heading", { name: "Recent scans" }).waitFor();
await page.waitForTimeout(6000);
await shot("overview");
await shot("overview-full", { fullPage: true });

// Live scan: the seeded running scan finishes ~28 s after page load, so capture it early.
await go("/scans?status=running");
const live = page.getByRole("link").filter({ hasText: "Demo lab — PR #482 check" });
await live.first().waitFor({ timeout: 5000 }).catch(() => undefined);
if (await live.count()) {
  await live.first().click();
  await page.getByRole("tab", { name: /Findings/ }).waitFor();
  await page.waitForTimeout(1500);
  await shot("scan-live");
} else {
  console.warn("running demo scan already finished; skipped scan-live");
}

// Scan detail: the completed full scan, findings tab, first finding open.
await go("/scans");
await page.getByRole("link", { name: "Demo lab — full scan" }).click();
await page.getByRole("table").first().waitFor();
await page.waitForTimeout(500);
await shot("scan-detail");
await page.getByRole("button", { name: /SQL injection/i }).first().click();
await page.getByRole("dialog").waitFor();
await page.waitForTimeout(400);
await shot("scan-detail-finding");

// New scan with a spec preview.
await go("/scans/new");
await page.getByRole("button", { name: "Use the demo lab" }).click();
await page.getByRole("button", { name: "Preview endpoints" }).click();
await page.getByText(/endpoints · \d+ require auth/).waitFor();
await page.waitForTimeout(300);
await shot("new-scan");
await shot("new-scan-full", { fullPage: true });

// Profiles + a profile drawer.
await go("/profiles");
await page.locator("#cat-injection").waitFor();
await shot("profiles");
await page.getByRole("button", { name: "SQL Injection", exact: true }).first().click();
await page.getByRole("dialog").waitFor();
await page.waitForTimeout(400);
await shot("profile-detail");

// Settings.
await go("/settings");
await page.getByRole("heading", { name: "Server" }).waitFor();
await shot("settings");

await browser.close();
if (problems.length) {
  console.error(`\n${problems.length} problem(s):\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
