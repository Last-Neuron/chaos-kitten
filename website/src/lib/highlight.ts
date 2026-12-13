import { createHighlighter, type Highlighter } from "shiki";

/**
 * Build-time syntax highlighting (Shiki). Output uses CSS variables for both
 * themes (`--shiki-light` / `--shiki-dark`), switched in globals.css, so no
 * highlighting JavaScript ships to the browser.
 */
export const SHIKI_THEMES = { light: "github-light", dark: "github-dark" } as const;

export const SHIKI_LANGS = [
  "bash",
  "shellsession",
  "powershell",
  "yaml",
  "json",
  "jsonc",
  "toml",
  "ini",
  "dotenv",
  "python",
  "javascript",
  "typescript",
  "tsx",
  "jsx",
  "html",
  "xml",
  "css",
  "markdown",
  "dockerfile",
  "http",
  "diff",
  "graphql",
  "sql",
  "go",
  "java",
  "rust",
  "mermaid",
] as const;

let highlighter: Promise<Highlighter> | null = null;

export function getHighlighter() {
  highlighter ??= createHighlighter({ themes: Object.values(SHIKI_THEMES), langs: [...SHIKI_LANGS] });
  return highlighter;
}

/** Resolve a fence language (or alias) to one that is loaded, else plain text. */
export async function resolveLang(lang: string | undefined) {
  if (!lang) return "text";
  const hl = await getHighlighter();
  const wanted = lang.toLowerCase();
  if (wanted === "console" || wanted === "shell-session") return "shellsession";
  return hl.getLoadedLanguages().includes(wanted) ? wanted : "text";
}

export async function highlightToHtml(code: string, lang: string) {
  const hl = await getHighlighter();
  return hl.codeToHtml(code, {
    lang: await resolveLang(lang),
    themes: SHIKI_THEMES,
    defaultColor: false,
  });
}
