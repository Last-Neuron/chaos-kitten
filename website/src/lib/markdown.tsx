import fs from "node:fs";
import path from "node:path";

import rehypeShikiFromHighlighter from "@shikijs/rehype/core";
import type { Element, ElementContent, Root, Text } from "hast";
import { toJsxRuntime } from "hast-util-to-jsx-runtime";
import { toString } from "hast-util-to-string";
import { imageSizeFromFile } from "image-size/fromFile";
import Link from "next/link";
import type { ComponentProps, ReactNode } from "react";
import { Fragment, jsx, jsxs } from "react/jsx-runtime";
import rehypeAutolinkHeadings from "rehype-autolink-headings";
import rehypeRaw from "rehype-raw";
import rehypeSanitize, { defaultSchema, type Options as SanitizeSchema } from "rehype-sanitize";
import rehypeSlug from "rehype-slug";
import remarkGfm from "remark-gfm";
import remarkParse from "remark-parse";
import remarkRehype from "remark-rehype";
import { unified } from "unified";
import { visit } from "unist-util-visit";

import { CopyButton } from "@/components/copy-button";

import { DOCS_ASSETS_ROUTE, DOCS_DIR, REPO_ROOT, getDocByRelPath } from "./docs";
import { SHIKI_THEMES, getHighlighter } from "./highlight";
import { LEARN_PREFIX } from "./learn";
import { blobUrl } from "./site";

export type TocItem = { id: string; text: string; depth: 2 | 3 };

type RenderOptions = {
  /** Path of the Markdown file relative to the repository root, e.g. "docs/guides/ci.md". */
  repoPath: string;
  /** Drop the first H1 (the page renders its own title). */
  stripTitle?: boolean;
};

/*
 * Sanitizing: docs are repository content, but they can contain raw HTML, so
 * they go through GitHub's sanitize schema (the same rules github.com uses
 * when rendering Markdown). Id clobbering is disabled because heading ids are
 * generated after sanitizing and footnote ids are already prefixed.
 */
const sanitizeSchema: SanitizeSchema = {
  ...defaultSchema,
  clobber: [],
  attributes: {
    ...defaultSchema.attributes,
    code: [["className", /^language-[\w+#.-]+$/]],
  },
};

const DOCS_PREFIX = path.relative(REPO_ROOT, DOCS_DIR).split(path.sep).join("/");
const ASSET_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg"]);
const CALLOUTS: Record<string, string> = {
  NOTE: "Note",
  TIP: "Tip",
  IMPORTANT: "Important",
  WARNING: "Warning",
  CAUTION: "Caution",
};

function isExternal(url: string) {
  return /^[a-z][a-z0-9+.-]*:/i.test(url) || url.startsWith("//");
}

function splitHash(url: string): [string, string] {
  const index = url.search(/[?#]/);
  return index === -1 ? [url, ""] : [url.slice(0, index), url.slice(index)];
}

function safeDecode(value: string) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Resolve a relative Markdown URL to a repository-relative path ("" = repo root, null = outside). */
function resolveRepoPath(fromRepoPath: string, target: string) {
  const resolved = target.startsWith("/")
    ? path.posix.normalize(target.slice(1))
    : path.posix.normalize(path.posix.join(path.posix.dirname(fromRepoPath), target));
  if (resolved === "." || resolved === "") return "";
  return resolved.startsWith("..") ? null : resolved.replace(/\/$/, "");
}

/** Rewrites links and images so repository-relative Markdown works on the site. */
function rehypeRepoLinks(options: { repoPath: string }) {
  return (tree: Root) => {
    visit(tree, "element", (node: Element) => {
      if (node.tagName === "a" && typeof node.properties.href === "string") {
        node.properties.href = rewriteHref(node.properties.href, options.repoPath);
        if (isExternal(node.properties.href)) node.properties.rel = ["noopener", "noreferrer"];
      }
      if (node.tagName === "img" && typeof node.properties.src === "string") {
        rewriteImage(node, options.repoPath);
      }
    });
  };
}

function rewriteHref(href: string, fromRepoPath: string) {
  if (!href || href.startsWith("#") || isExternal(href)) return href;
  const [rawPath, suffix] = splitHash(href);
  const repoPath = resolveRepoPath(fromRepoPath, safeDecode(rawPath));
  if (repoPath === null) return blobUrl("");
  if (DOCS_PREFIX && (repoPath === DOCS_PREFIX || repoPath.startsWith(`${DOCS_PREFIX}/`))) {
    const rel = repoPath.slice(DOCS_PREFIX.length).replace(/^\//, "");
    const candidates = rel.toLowerCase().endsWith(".md")
      ? [rel]
      : [`${rel}/index.md`, `${rel}/README.md`, `${rel}.md`].map((item) => item.replace(/^\//, ""));
    for (const candidate of candidates) {
      const doc = getDocByRelPath(candidate);
      if (doc) return `${doc.href}${suffix.startsWith("#") ? suffix : ""}`;
    }
  }
  // One /learn guide linking to another.
  if (repoPath.startsWith(`${LEARN_PREFIX}/`) && repoPath.endsWith(".md")) {
    return `/learn/${path.posix.basename(repoPath, ".md")}/${suffix}`;
  }
  // Anything else in the repository (source files, unpublished docs) opens on GitHub.
  return `${blobUrl(repoPath)}${suffix}`;
}

function rewriteImage(node: Element, fromRepoPath: string) {
  const src = String(node.properties.src);
  node.properties.loading = "lazy";
  node.properties.decoding = "async";
  if (isExternal(src) || src.startsWith("data:")) return;
  const repoPath = resolveRepoPath(fromRepoPath, safeDecode(splitHash(src)[0]));
  if (repoPath === null || !DOCS_PREFIX || !repoPath.startsWith(`${DOCS_PREFIX}/`)) return;
  const rel = repoPath.slice(DOCS_PREFIX.length + 1);
  if (!ASSET_EXTENSIONS.has(path.posix.extname(rel).toLowerCase())) return;
  // Served from public/docs-assets (copied by scripts/copy-docs-assets.mjs).
  node.properties.src = `${DOCS_ASSETS_ROUTE}/${rel.split("/").map(encodeURIComponent).join("/")}`;
  node.properties.dataSizeFrom = path.join(DOCS_DIR, rel);
}

/** Adds intrinsic width/height to local images so they never shift the layout. */
async function addImageSizes(tree: Root) {
  const pending: Promise<void>[] = [];
  visit(tree, "element", (node: Element) => {
    const file = node.properties.dataSizeFrom;
    if (node.tagName !== "img" || typeof file !== "string") return;
    delete node.properties.dataSizeFrom;
    if (node.properties.width || !fs.existsSync(file)) return;
    pending.push(
      imageSizeFromFile(file)
        .then((size) => {
          if (size.width && size.height) {
            node.properties.width = size.width;
            node.properties.height = size.height;
          }
        })
        .catch(() => undefined),
    );
  });
  await Promise.all(pending);
}

/** GitHub-style alerts: `> [!NOTE]` ... */
function rehypeCallouts() {
  return (tree: Root) => {
    visit(tree, "element", (node: Element) => {
      if (node.tagName !== "blockquote") return;
      const firstParagraph = node.children.find(
        (child): child is Element => child.type === "element" && child.tagName === "p",
      );
      const firstText = firstParagraph?.children[0];
      if (!firstParagraph || firstText?.type !== "text") return;
      const match = /^\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/i.exec(firstText.value);
      if (!match) return;
      const kind = match[1].toUpperCase();
      firstText.value = firstText.value.slice(match[0].length);
      if (firstParagraph.children[1]?.type === "element" && (firstParagraph.children[1] as Element).tagName === "br") {
        firstParagraph.children.splice(1, 1);
      }
      node.tagName = "div";
      node.properties = { className: ["callout", `callout-${kind.toLowerCase()}`] };
      const title: Element = {
        type: "element",
        tagName: "p",
        properties: { className: ["callout-title"] },
        children: [{ type: "text", value: CALLOUTS[kind] } satisfies Text],
      };
      node.children.unshift(title);
    });
  };
}

function rehypeStripTitle(options: { enabled: boolean }) {
  return (tree: Root) => {
    if (!options.enabled) return;
    const index = tree.children.findIndex((node) => node.type === "element" && node.tagName === "h1");
    if (index !== -1) tree.children.splice(index, 1);
  };
}

function rehypeCollectToc(options: { toc: TocItem[] }) {
  return (tree: Root) => {
    visit(tree, "element", (node: Element) => {
      if ((node.tagName === "h2" || node.tagName === "h3") && typeof node.properties.id === "string") {
        const text = toString(node).trim();
        if (text) options.toc.push({ id: node.properties.id, text, depth: node.tagName === "h2" ? 2 : 3 });
      }
    });
  };
}

/** Records the fence language on <pre> so the code block can show it. */
const languageLabel = {
  name: "language-label",
  pre(this: { options: { lang: string } }, node: Element) {
    const lang = this.options.lang;
    if (lang && lang !== "text") node.properties.dataLanguage = lang;
  },
};

function MarkdownLink({ href = "", children, ...props }: ComponentProps<"a">) {
  if (href.startsWith("/")) {
    return (
      <Link href={href} {...props}>
        {children}
      </Link>
    );
  }
  return (
    <a href={href} {...props}>
      {children}
    </a>
  );
}

function MarkdownPre({ node, children, ...props }: ComponentProps<"pre"> & { node?: Element }) {
  const text = node ? toString(node).replace(/\n$/, "") : "";
  const language = typeof node?.properties.dataLanguage === "string" ? node.properties.dataLanguage : undefined;
  return (
    <div className="group/code relative">
      <pre {...props}>{children}</pre>
      <div className="absolute top-2 right-2 flex items-center gap-1 opacity-100 transition-opacity sm:opacity-0 sm:group-focus-within/code:opacity-100 sm:group-hover/code:opacity-100">
        {language ? <span className="font-mono text-[11px] text-subtle">{language}</span> : null}
        <CopyButton text={text} label="Copy code" className="bg-surface/80 backdrop-blur" />
      </div>
    </div>
  );
}

/**
 * Markdown → React (server-side, at build time):
 * remark-parse + GFM → rehype (raw HTML parsed, then sanitized) → repo link
 * rewriting → callouts → heading ids/anchors → Shiki highlighting → JSX.
 */
export async function renderMarkdown(
  markdown: string,
  { repoPath, stripTitle = false }: RenderOptions,
): Promise<{ content: ReactNode; toc: TocItem[] }> {
  const toc: TocItem[] = [];
  const highlighter = await getHighlighter();

  const processor = unified()
    .use(remarkParse)
    .use(remarkGfm)
    .use(remarkRehype, { allowDangerousHtml: true })
    .use(rehypeRaw)
    .use(rehypeSanitize, sanitizeSchema)
    .use(rehypeStripTitle, { enabled: stripTitle })
    .use(rehypeRepoLinks, { repoPath })
    .use(rehypeCallouts)
    .use(rehypeSlug)
    .use(rehypeCollectToc, { toc })
    .use(rehypeAutolinkHeadings, {
      behavior: "append",
      test: ["h2", "h3", "h4"],
      properties: (node: Element) => ({
        className: ["heading-anchor"],
        ariaLabel: `Link to section: ${toString(node).trim()}`,
      }),
      content: { type: "element", tagName: "span", properties: { ariaHidden: "true" }, children: [{ type: "text", value: "#" }] } satisfies ElementContent,
    })
    .use(rehypeShikiFromHighlighter, highlighter, {
      themes: SHIKI_THEMES,
      defaultColor: false,
      fallbackLanguage: "text",
      transformers: [languageLabel],
    });

  const tree = (await processor.run(processor.parse(markdown))) as Root;
  await addImageSizes(tree);

  const content = toJsxRuntime(tree, {
    Fragment,
    jsx,
    jsxs,
    passNode: true,
    components: {
      a: MarkdownLink,
      pre: MarkdownPre,
    },
  });
  return { content, toc };
}
