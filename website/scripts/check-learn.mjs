#!/usr/bin/env node
// Checks content/learn/*.md before every build, so a guide cannot ship with a
// title or description that search results would cut, a duplicate title, a
// missing share card or a broken link to another guide or a docs page.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parse } from "yaml";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const dir = path.join(root, "content", "learn");
const problems = [];
const seen = new Map();
const llms = readFileSync(path.join(root, "public", "llms.txt"), "utf8");

for (const file of readdirSync(dir).filter((name) => name.endsWith(".md"))) {
  const slug = file.slice(0, -3);
  const fail = (text) => problems.push(`${file}: ${text}`);
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(readFileSync(path.join(dir, file), "utf8"));
  if (!match) {
    fail("no frontmatter");
    continue;
  }
  const data = parse(match[1]);
  const body = match[2];
  for (const key of ["title", "heading", "nav", "description", "updated"]) if (!data[key]) fail(`missing "${key}"`);
  if (!Number.isInteger(data.order)) fail('"order" must be a whole number');
  if (String(data.title).length > 60) fail(`title has ${data.title.length} characters (at most 60)`);
  const length = String(data.description).length;
  if (length < 70 || length > 160) fail(`description has ${length} characters (70 to 160)`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(String(data.updated))) fail('"updated" must be YYYY-MM-DD');
  if (seen.has(data.title)) fail(`same title as ${seen.get(data.title)}`);
  seen.set(data.title, file);
  if (!existsSync(path.join(root, "public", "og", "learn", `${slug}.jpg`))) fail("no share card; run scripts/learn-cards.mjs");
  if (!llms.includes(`/learn/${slug}/`)) fail("not listed in public/llms.txt");
  for (const [, target] of body.matchAll(/\]\((?!https?:|#)([^)#\s]+)[^)]*\)/g)) {
    if (!existsSync(path.resolve(dir, target))) fail(`broken link ${target}`);
  }
}

if (problems.length > 0) {
  console.error(`[learn] ${problems.length} problem(s):\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`[learn] ${seen.size} guides ok`);
