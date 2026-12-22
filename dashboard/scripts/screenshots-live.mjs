#!/usr/bin/env node
/**
 * Capture product screenshots of the REAL dashboard (`chaos-kitten serve`)
 * scanning the Vulnerable Kitten Lab. These are the images used by the docs
 * and the website; `screenshots.mjs` captures the mock demo build instead.
 *
 *   python examples/demo_api/app.py                          # the lab on :5000
 *   chaos-kitten serve --data-dir "$(mktemp -d)" --no-open   # an EMPTY data dir
 *   node scripts/screenshots-live.mjs --url http://127.0.0.1:8484 \
 *     --token <token from the printed #token= link> --lab http://127.0.0.1:5000 --out ./shots
 *
 * It starts three scans through the API and the UI (a quick one, one it
 * cancels, and the main one with two identities and the lab's MCP servers
 * /mcp and /mcp-secure), then writes 1440x900 PNGs at --scale (default 2), dark unless --light is given:
 * new-scan, scan-live, scan-detail, scan-finding, scan-mcp-finding,
 * scan-endpoints, overview, profiles, settings. It refuses to run against a server that
 * already has scans, so it never mixes your own history into the images.
 * Exits non-zero if the page logged console errors.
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

const base = opt("url", "http://127.0.0.1:8484").replace(/[#/]+$/, "");
const token = opt("token", process.env.CHAOS_KITTEN_SERVER_TOKEN ?? "");
const lab = opt("lab", "http://127.0.0.1:5000").replace(/\/+$/, "");
const out = path.resolve(opt("out", "./shots"));
const scale = Number(opt("scale", "2"));
const theme = args.includes("--light") ? "light" : "dark";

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

/** Call the API from Node (not the page), so these calls never show up as page errors. */
async function api(route, init = {}) {
  const headers = { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) };
  const res = await fetch(`${base}/api/v1${route}`, { ...init, headers });
  const text = await res.text();
  if (!res.ok) throw new Error(`${init.method ?? "GET"} ${route}: HTTP ${res.status} ${text.slice(0, 200)}`);
  return text ? JSON.parse(text) : null;
}

const FINAL = new Set(["completed", "failed", "cancelled", "incomplete"]);
async function settled(id, timeoutMs = 300_000) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    const scan = await api(`/scans/${id}`);
    if (FINAL.has(scan.status)) return scan;
    if (Date.now() > end) throw new Error(`scan ${id} is still ${scan.status}`);
    await new Promise((r) => setTimeout(r, 1000));
  }
}

const existing = await api("/scans?limit=1");
if (existing.total > 0) {
  console.error("The server already has scans: start `chaos-kitten serve` with an empty --data-dir.");
  process.exit(2);
}

// History: a quick scan with an auto-discovered spec, and one cancelled early.
const quick = await api("/scans", { method: "POST", body: JSON.stringify({ name: "Lab smoke test", target: lab, intensity: "low" }) });
await settled(quick.id);
const stopped = await api("/scans", {
  method: "POST",
  body: JSON.stringify({ name: "Lab, full fuzz", target: lab, spec_url: `${lab}/openapi.yaml`, intensity: "high" }),
});
await new Promise((r) => setTimeout(r, 2500));
await api(`/scans/${stopped.id}/cancel`, { method: "POST" });
await settled(stopped.id);

await mkdir(out, { recursive: true });
const browser = await chromium.launch();
const context = await browser.newContext({
  viewport: { width: 1440, height: 900 },
  deviceScaleFactor: scale,
  colorScheme: theme,
  reducedMotion: "reduce",
});
await context.addInitScript((value) => localStorage.setItem("chaos-kitten.theme", value), theme);
const page = await context.newPage();
const problems = [];
page.on("console", (m) => {
  if (m.type() === "error") problems.push(m.text());
});
page.on("pageerror", (e) => problems.push(String(e)));

const shot = async (name) => {
  await page.mouse.move(0, 0);
  await page.waitForTimeout(500);
  const file = path.join(out, `${name}.png`);
  await page.screenshot({ path: file });
  console.log(`[screenshots] ${file}`);
};

// Sign in the way a user does: open the printed link (the app strips the token).
await page.goto(`${base}/${token ? `#token=${token}` : ""}`);
await page.getByText("Connected").first().waitFor({ timeout: 15_000 });

// The main scan, from the New scan page: the lab spec, high intensity, alice + bob.
await page.goto(`${base}/scans/new`);
await page.getByLabel("Target URL").fill(lab);
await page.getByLabel("Scan name").fill("Vulnerable Kitten Lab");
await page.getByRole("radio", { name: "From URL" }).click();
await page.getByLabel("Spec URL").fill(`${lab}/openapi.yaml`);
// The lab's MCP servers: /mcp (open, vulnerable tools) and /mcp-secure (bearer token required).
await page.getByRole("button", { name: "Add MCP server" }).click();
await page.getByRole("textbox", { name: "MCP server 1" }).fill("/mcp");
await page.getByRole("button", { name: "Add MCP server" }).click();
await page.getByRole("textbox", { name: "MCP server 2" }).fill("/mcp-secure");
await page.locator("#sec-intensity").getByText("High", { exact: true }).click();
const auth = page.locator("#sec-auth");
await auth.getByRole("radiogroup", { name: "Default identity" }).getByRole("radio", { name: "Bearer token" }).click();
await auth.getByLabel("Token").first().fill("alice-token");
await auth.getByRole("switch", { name: /second identity/i }).press("Space");
await auth.getByRole("radiogroup", { name: "Second identity" }).getByRole("radio", { name: "Bearer token" }).click();
await auth.getByLabel("Token").nth(1).fill("bob-token");
// Preview after the credentials are set: /mcp-secure lists its tools with alice's token.
await page.getByRole("button", { name: "Preview endpoints" }).click();
await page.getByText(/endpoints.* · \d+ require auth/).waitFor({ timeout: 20_000 });
// Start at the spec section: the spec URL, the MCP servers and the top of the preview.
await page.evaluate(() => {
  const section = document.getElementById("sec-spec");
  if (section) window.scrollTo(0, section.getBoundingClientRect().top + window.scrollY - 32);
});
await shot("new-scan");

await page.getByRole("button", { name: /Launch scan/ }).click();
await page.waitForURL(/\/scans\/\d{8}-\d{6}-[a-f0-9]+/, { timeout: 20_000 });
const mainId = new URL(page.url()).pathname.split("/scans/")[1];
await page.getByText(/Live/).first().waitFor({ timeout: 15_000 });
await page.waitForTimeout(9000); // let some findings arrive
await page.evaluate(() => window.scrollTo(0, 0));
for (const button of await page.getByRole("button", { name: "Dismiss notification", exact: true }).all()) {
  await button.click().catch(() => undefined);
}
await shot("scan-live");
await settled(mainId);

await page.goto(`${base}/scans/${mainId}`);
await page.getByRole("table").first().locator("tbody tr").first().waitFor();
await page.waitForLoadState("networkidle");
await shot("scan-detail");

const rows = page.getByRole("table").first().locator("tbody tr");
await rows.filter({ hasText: /SQL injection/ }).filter({ hasText: "/api/login" }).first().click();
await page.getByRole("dialog").getByText("Proof of concept").waitFor({ timeout: 10_000 });
await shot("scan-finding");
await page.keyboard.press("Escape");

// An MCP tool finding: the decoded tool output of the JSON-RPC answer.
await rows.filter({ hasText: /Path traversal/ }).filter({ hasText: "read_file" }).first().click();
await page.getByRole("dialog").getByText("Tool output (decoded)").first().waitFor({ timeout: 10_000 });
await shot("scan-mcp-finding");
await page.keyboard.press("Escape");

await page.getByRole("tab", { name: /Endpoints/ }).click();
await page.getByRole("searchbox", { name: "Filter endpoints" }).fill("mcp");
await page.getByRole("table", { name: "Endpoint coverage" }).waitFor();
await shot("scan-endpoints");

for (const [route, name] of [
  ["/", "overview"],
  ["/profiles", "profiles"],
  ["/settings", "settings"],
]) {
  await page.goto(`${base}${route}`);
  await page.waitForLoadState("networkidle");
  await page.waitForTimeout(600);
  await shot(name);
}

await browser.close();
if (problems.length) {
  console.error(`console errors:\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
