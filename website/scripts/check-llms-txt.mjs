#!/usr/bin/env node
// Checks public/llms.txt before every build: each link to a docs page on the
// site must point at a published page under ../docs (docs/x/y.md becomes
// /docs/x/y/), and the version it states must match src/lib/site.ts. A docs
// page that was renamed or removed fails the build instead of leaving a dead
// link for AI agents. Missing ../docs is not an error (the site then renders a
// placeholder), the same as in copy-docs-assets.mjs.
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const config = JSON.parse(readFileSync(path.join(root, "docs.config.json"), "utf8"));
const docsDir = path.resolve(root, config.docsDir);
const text = readFileSync(path.join(root, "public", "llms.txt"), "utf8");
const site = readFileSync(path.join(root, "src", "lib", "site.ts"), "utf8");

const siteUrl = site.match(/export const SITE_URL = "([^"]+)"/)?.[1];
const version = site.match(/export const VERSION = "([^"]+)"/)?.[1];
const problems = [];

if (!siteUrl || !version) problems.push("could not read SITE_URL or VERSION from src/lib/site.ts");
else if (!text.includes(`Version ${version}`)) problems.push(`llms.txt does not say "Version ${version}"`);

if (siteUrl && existsSync(docsDir)) {
  const links = [...text.matchAll(/\]\((https?:\/\/[^)\s]+)\)/g)].map((match) => match[1]);
  const excluded = (relative) =>
    relative.split("/").some((part) => config.excludeDirs.includes(part)) ||
    config.excludeFilePatterns.some((pattern) => new RegExp(pattern).test(`${relative}.md`));
  for (const link of links.filter((url) => url.startsWith(`${siteUrl}/docs/`))) {
    const relative = link.slice(`${siteUrl}/docs/`.length).replace(/\/$/, "");
    const candidates = relative
      ? [`${relative}.md`, `${relative}/index.md`, `${relative}/README.md`]
      : ["index.md", "README.md"];
    const found = candidates.some((file) => existsSync(path.join(docsDir, file)));
    if (!link.endsWith("/")) problems.push(`${link}: docs URLs end with a slash`);
    else if (!found || excluded(relative)) problems.push(`${link}: no published page at docs/${candidates[0]}`);
  }
}

if (problems.length > 0) {
  console.error(`[llms.txt] ${problems.length} problem(s):\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log("[llms.txt] ok");
