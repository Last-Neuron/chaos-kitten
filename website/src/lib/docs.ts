import fs from "node:fs";
import path from "node:path";

import { parse as parseYaml } from "yaml";

import docsConfig from "../../docs.config.json";

/**
 * Discovers the repository's Markdown docs (../docs/**\/*.md) at build time.
 *
 * Generic on purpose: works with today's flat files and with the planned
 * getting-started/ guides/ reference/ concepts/ project/ layout.
 *   - URL:    docs/<path>.md -> /docs/<path>/ ; index.md / README.md -> folder URL
 *   - title:  frontmatter `title`, else the first H1, else the file name
 *   - order:  frontmatter `order` (ascending), then `leadingPages` from
 *             docs.config.json, then file name
 *   - label:  frontmatter `sidebar_label` overrides the sidebar text
 *   - hidden: frontmatter `draft: true` or excluded folders/patterns in docs.config.json
 */

export const REPO_ROOT = path.resolve(process.cwd(), "..");
export const DOCS_DIR = path.resolve(process.cwd(), docsConfig.docsDir);
export const DOCS_ASSETS_ROUTE = docsConfig.assetsRoute;
/** Show the "docs are being rewritten for 1.0" notice (docs.config.json). */
export const SHOW_REWRITE_NOTICE: boolean = docsConfig.rewriteNotice;

const EXCLUDE_DIRS = new Set(docsConfig.excludeDirs);
const EXCLUDE_PATTERNS = docsConfig.excludeFilePatterns.map((pattern) => new RegExp(pattern, "i"));
const SECTION_ORDER: readonly string[] = docsConfig.sectionOrder;
const LEADING_PAGES: readonly string[] = docsConfig.leadingPages;

export type DocFrontmatter = {
  title?: string;
  description?: string;
  order?: number;
  sidebar_label?: string;
  draft?: boolean;
};

export type Doc = {
  /** URL segments below /docs ([] for the docs home). */
  slug: string[];
  href: string;
  /** Path relative to docs/, POSIX separators. */
  relPath: string;
  /** Path relative to the repository root (for GitHub edit links). */
  repoPath: string;
  title: string;
  navTitle: string;
  description: string;
  order: number;
  isIndex: boolean;
  /** Folder segments relative to docs/ ([] for top-level files). */
  dir: string[];
  body: string;
};

export type NavDoc = { type: "doc"; title: string; href: string };
export type NavSection = { type: "section"; title: string; href?: string; items: NavItem[] };
export type NavItem = NavDoc | NavSection;

const ACRONYMS: Record<string, string> = {
  api: "API",
  apis: "APIs",
  ci: "CI",
  cli: "CLI",
  faq: "FAQ",
  llm: "LLM",
  sarif: "SARIF",
  json: "JSON",
  yaml: "YAML",
  http: "HTTP",
  graphql: "GraphQL",
  openapi: "OpenAPI",
  owasp: "OWASP",
  jwt: "JWT",
  gitlab: "GitLab",
  github: "GitHub",
};

/** "getting-started" -> "Getting started", "ci" -> "CI". */
export function prettify(name: string) {
  const words = name
    .replace(/\.md$/i, "")
    .split(/[-_\s]+/)
    .filter(Boolean)
    .map((word) => ACRONYMS[word.toLowerCase()] ?? word.toLowerCase());
  if (words.length === 0) return name;
  const [first, ...rest] = words;
  const head = ACRONYMS[first.toLowerCase()] ? first : first.charAt(0).toUpperCase() + first.slice(1);
  return [head, ...rest].join(" ");
}

/** Drop HTML tags (and any stray "<" or ">") character by character. */
function stripTags(text: string) {
  let out = "";
  let inTag = false;
  for (const ch of text) {
    if (ch === "<") inTag = true;
    else if (ch === ">") inTag = false;
    else if (!inTag) out += ch;
  }
  return out;
}

/** Strip inline Markdown and emoji from a heading so it works as plain text. */
export function plainText(markdown: string) {
  return stripTags(
    markdown.replace(/!\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/\[([^\]]*)\]\([^)]*\)/g, "$1"),
  )
    .replace(/[`*_~]/g, "")
    .replace(/\p{Extended_Pictographic}️?/gu, "")
    .replace(/\s+/g, " ")
    .trim();
}

export function splitFrontmatter(source: string): { data: DocFrontmatter; body: string } {
  const match = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(source);
  if (!match) return { data: {}, body: source };
  let data: DocFrontmatter = {};
  try {
    const parsed: unknown = parseYaml(match[1]);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) data = parsed as DocFrontmatter;
  } catch {
    // Invalid frontmatter: render the document anyway, without metadata.
  }
  return { data, body: source.slice(match[0].length) };
}

/** Markdown with fenced code blocks blanked out (so `# comment` lines in code are not headings). */
function withoutCode(markdown: string) {
  return markdown.replace(/^(```|~~~)[\s\S]*?^\1[^\n]*$/gm, "");
}

function firstHeading(markdown: string) {
  const match = /^#\s+(.+?)\s*#*\s*$/m.exec(withoutCode(markdown));
  return match ? plainText(match[1]) : undefined;
}

function firstParagraph(markdown: string) {
  const blocks = withoutCode(markdown)
    .split(/\n\s*\n/)
    .map((block) => block.trim())
    .filter(Boolean);
  for (const block of blocks) {
    if (/^(#|>|\||[-*+] |\d+\. |<|!\[|---)/.test(block)) continue;
    const text = plainText(block);
    if (text.length > 40) return text.length > 180 ? `${text.slice(0, 177).replace(/\s+\S*$/, "")}…` : text;
  }
  return "";
}

function isExcluded(relPath: string) {
  const parts = relPath.split("/");
  if (parts.slice(0, -1).some((part) => EXCLUDE_DIRS.has(part) || part.startsWith("."))) return true;
  return EXCLUDE_PATTERNS.some((pattern) => pattern.test(parts[parts.length - 1]));
}

function walk(dir: string, out: string[] = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (entry.isFile() && entry.name.toLowerCase().endsWith(".md")) out.push(full);
  }
  return out;
}

function loadDoc(file: string): Doc | null {
  const relPath = path.relative(DOCS_DIR, file).split(path.sep).join("/");
  if (isExcluded(relPath)) return null;
  const { data, body } = splitFrontmatter(fs.readFileSync(file, "utf8"));
  if (data.draft === true) return null;

  const segments = relPath.replace(/\.md$/i, "").split("/");
  const base = segments[segments.length - 1];
  const isIndex = /^(index|readme)$/i.test(base);
  const slug = isIndex ? segments.slice(0, -1) : segments;
  const dir = segments.slice(0, -1);
  const fallbackTitle = isIndex ? (dir.length ? prettify(dir[dir.length - 1]) : "Documentation") : prettify(base);
  const title = (typeof data.title === "string" && plainText(data.title)) || firstHeading(body) || fallbackTitle;

  return {
    slug,
    href: slug.length ? `/docs/${slug.map(encodeURIComponent).join("/")}/` : "/docs/",
    relPath,
    repoPath: path.relative(REPO_ROOT, file).split(path.sep).join("/"),
    title,
    navTitle: (typeof data.sidebar_label === "string" && data.sidebar_label) || (isIndex && dir.length === 0 ? "Overview" : title),
    description: (typeof data.description === "string" && data.description) || firstParagraph(body),
    order: typeof data.order === "number" ? data.order : Number.POSITIVE_INFINITY,
    isIndex,
    dir,
    body,
  };
}

function leadingRank(doc: Doc) {
  const rank = LEADING_PAGES.indexOf(path.posix.basename(doc.relPath, ".md").toLowerCase());
  return rank === -1 ? Number.MAX_SAFE_INTEGER : rank;
}

function compareDocs(a: Doc, b: Doc) {
  if (a.isIndex !== b.isIndex) return a.isIndex ? -1 : 1;
  if (a.order !== b.order) return a.order - b.order;
  const rank = leadingRank(a) - leadingRank(b);
  if (rank !== 0) return rank;
  return a.relPath.localeCompare(b.relPath);
}

function compareSections(a: string, b: string) {
  const ia = SECTION_ORDER.indexOf(a);
  const ib = SECTION_ORDER.indexOf(b);
  if (ia !== ib) return (ia === -1 ? Number.MAX_SAFE_INTEGER : ia) - (ib === -1 ? Number.MAX_SAFE_INTEGER : ib);
  return a.localeCompare(b);
}

type DocsIndex = { docs: Doc[]; nav: NavItem[]; ordered: Doc[] };
let cache: DocsIndex | null = null;

function buildNav(docs: Doc[], depth: number): { nav: NavItem[]; ordered: Doc[] } {
  const here = docs.filter((doc) => doc.dir.length === depth).sort(compareDocs);
  const childNames = [...new Set(docs.filter((doc) => doc.dir.length > depth).map((doc) => doc.dir[depth]))].sort(
    depth === 0 ? compareSections : (a, b) => a.localeCompare(b),
  );

  const nav: NavItem[] = [];
  const ordered: Doc[] = [];
  // The folder's own index page becomes the section link, not a child item.
  for (const doc of here) {
    if (doc.isIndex && depth > 0) continue;
    nav.push({ type: "doc", title: doc.navTitle, href: doc.href });
    ordered.push(doc);
  }
  for (const name of childNames) {
    const inFolder = docs.filter((doc) => doc.dir[depth] === name);
    const index = inFolder.find((doc) => doc.isIndex && doc.dir.length === depth + 1);
    const child = buildNav(inFolder, depth + 1);
    nav.push({
      type: "section",
      // A folder index can rename its section with `sidebar_label`.
      title: index && index.navTitle !== index.title ? index.navTitle : prettify(name),
      href: index?.href,
      items: child.nav,
    });
    if (index) ordered.push(index);
    ordered.push(...child.ordered);
  }
  return { nav, ordered };
}

export function getDocsIndex(): DocsIndex {
  if (cache) return cache;
  const files = fs.existsSync(DOCS_DIR) ? walk(DOCS_DIR) : [];
  const docs = files.map(loadDoc).filter((doc): doc is Doc => doc !== null);
  const { nav, ordered } = buildNav(docs, 0);
  cache = { docs, nav, ordered };
  return cache;
}

export function getAllDocs() {
  return getDocsIndex().ordered;
}

export function getDocBySlug(slug: string[]) {
  const key = slug.map((part) => decodeURIComponent(part)).join("/");
  return getDocsIndex().docs.find((doc) => doc.slug.join("/") === key) ?? null;
}

export function getDocByRelPath(relPath: string) {
  return getDocsIndex().docs.find((doc) => doc.relPath === relPath) ?? null;
}

export function getPrevNext(doc: Doc) {
  const ordered = getDocsIndex().ordered;
  const index = ordered.findIndex((item) => item.relPath === doc.relPath);
  return {
    prev: index > 0 ? ordered[index - 1] : null,
    next: index >= 0 && index < ordered.length - 1 ? ordered[index + 1] : null,
  };
}

/** Breadcrumb trail of section names for a doc. */
export function getBreadcrumbs(doc: Doc) {
  const crumbs: { title: string; href?: string }[] = [];
  for (let depth = 1; depth <= doc.dir.length; depth += 1) {
    const dir = doc.dir.slice(0, depth);
    if (doc.isIndex && depth === doc.dir.length) break;
    const index = getDocsIndex().docs.find((item) => item.isIndex && item.dir.join("/") === dir.join("/"));
    crumbs.push({ title: prettify(dir[dir.length - 1]), href: index?.href });
  }
  return crumbs;
}

/** Legacy / planned URLs that must resolve even before the doc exists. */
export const DOC_ALIASES: Record<string, string[]> = {
  "getting-started/quickstart": ["getting-started/quickstart", "quickstart", "getting-started", "getting_started"],
};

/** Best existing target for an alias, or the docs home. */
export function resolveAlias(alias: string) {
  for (const candidate of DOC_ALIASES[alias] ?? []) {
    const doc = getDocsIndex().docs.find((item) => item.slug.join("/") === candidate);
    if (doc) return doc;
  }
  return null;
}
