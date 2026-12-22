#!/usr/bin/env node
// Populates public/demo/ with the dashboard's static mock build
// (`npm run build:demo` in ../dashboard → ../dashboard/dist-demo), which is
// served at https://chaos-kitten.vercel.app/demo/ as an interactive tour.
//
//   node scripts/copy-demo.mjs                     copy if the build exists
//   node scripts/copy-demo.mjs --build-dashboard   build it first if missing
//                                                  (used by `npm run build:vercel`)
//   CHAOS_KITTEN_DEMO_DIR=/path node scripts/...   copy from another directory
//
// If no build is available, public/demo/ is removed and next.config.ts
// registers the fallback page (src/app/(marketing)/demo/page.fallback.tsx)
// instead, so the website build never fails because of the dashboard.
import { execSync } from "node:child_process";
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dashboardDir = path.resolve(root, "..", "dashboard");
const sourceDir = process.env.CHAOS_KITTEN_DEMO_DIR
  ? path.resolve(process.env.CHAOS_KITTEN_DEMO_DIR)
  : path.join(dashboardDir, "dist-demo");
const targetDir = path.join(root, "public", "demo");
const wantsBuild = process.argv.includes("--build-dashboard");

const log = (message) => console.log(`[demo] ${message}`);

function tryBuildDashboard() {
  if (!existsSync(path.join(dashboardDir, "package.json"))) {
    log("../dashboard not found; cannot build the demo.");
    return;
  }
  try {
    const run = (cmd) => execSync(cmd, { cwd: dashboardDir, stdio: "inherit", env: process.env });
    // Vercel restores node_modules from the previous deployment, which may be
    // incomplete or older than the lock file, so always install there.
    if (process.env.VERCEL || !existsSync(path.join(dashboardDir, "node_modules", ".bin", "vite"))) {
      log("installing dashboard dependencies (npm ci)...");
      // Vercel builds with NODE_ENV=production, which makes npm leave out the
      // devDependencies, and Vite is one of them.
      run("npm ci --include=dev --no-audit --no-fund");
    }
    log("building the dashboard demo (npm run build:demo)...");
    run("npm run build:demo");
  } catch (error) {
    log(`dashboard demo build failed (${error.message.split("\n")[0]}); using the fallback page.`);
  }
}

rmSync(targetDir, { recursive: true, force: true });

if (wantsBuild && !process.env.CHAOS_KITTEN_DEMO_DIR && !existsSync(path.join(sourceDir, "index.html"))) {
  tryBuildDashboard();
}

const indexHtml = path.join(sourceDir, "index.html");
if (!existsSync(indexHtml)) {
  log(`no dashboard demo build at ${path.relative(root, sourceDir)}; /demo/ will use the fallback page.`);
  process.exit(0);
}

const html = readFileSync(indexHtml, "utf8");
if (/(?:src|href)="\/(?!\/)(?!demo\/)/.test(html)) {
  log(
    "warning: index.html references root-absolute URLs; build the demo with a relative (./) or /demo/ base or its assets will 404.",
  );
}

cpSync(sourceDir, targetDir, { recursive: true });
// The dashboard's own <title> is just its name. On the public site the page
// needs a title, a description and a canonical URL that say what it is.
const DEMO_DESCRIPTION = "Click through the Chaos Kitten dashboard with sample scan results: findings, evidence and reports. Nothing to install, no account.";
writeFileSync(
  path.join(targetDir, "index.html"),
  html
    .replace(/<title>[^<]*<\/title>/, '<title>Live demo: API security dashboard · Chaos Kitten</title><link rel="canonical" href="https://chaos-kitten.vercel.app/demo/" />')
    .replace(/<meta name="description"[^>]*>/, `<meta name="description" content="${DEMO_DESCRIPTION}" />`),
);
log(`copied ${path.relative(root, sourceDir) || sourceDir} → public/demo/`);
