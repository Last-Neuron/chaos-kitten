import fs from "node:fs";
import path from "node:path";

import { splitFrontmatter } from "./docs";

/**
 * The /learn guides: plain-language pages in content/learn/*.md that answer the
 * questions people search for. Unlike ../docs they belong to the website only.
 * Frontmatter: `title` (the <title>, up to 60 characters), `heading` (the h1),
 * `nav` (short label), `description` (up to 160 characters), `updated`
 * (YYYY-MM-DD, change it when the text changes) and `order`.
 * scripts/check-learn.mjs checks those rules before every build.
 */
const LEARN_DIR = path.join(process.cwd(), "content", "learn");
export const LEARN_PREFIX = "website/content/learn";

export type Guide = {
  slug: string;
  href: string;
  repoPath: string;
  title: string;
  heading: string;
  nav: string;
  description: string;
  updated: string;
  order: number;
  /** Share card, made by scripts/learn-cards.mjs. */
  image: string;
  body: string;
};

let cache: Guide[] | null = null;

export function getGuides(): Guide[] {
  if (cache) return cache;
  cache = fs
    .readdirSync(LEARN_DIR)
    .filter((file) => file.endsWith(".md"))
    .map((file) => {
      const slug = file.slice(0, -3);
      const { data, body } = splitFrontmatter(fs.readFileSync(path.join(LEARN_DIR, file), "utf8"));
      const fields = data as Record<string, unknown>;
      const text = (key: string) => {
        const value = fields[key];
        if (typeof value !== "string" || !value) throw new Error(`content/learn/${file}: missing "${key}"`);
        return value;
      };
      return {
        slug,
        href: `/learn/${encodeURIComponent(slug)}/`,
        repoPath: `${LEARN_PREFIX}/${file}`,
        title: text("title"),
        heading: text("heading"),
        nav: text("nav"),
        description: text("description"),
        updated: text("updated"),
        order: Number(fields.order),
        image: `/og/learn/${slug}.jpg`,
        body,
      };
    })
    .sort((a, b) => a.order - b.order);
  return cache;
}

export function getGuide(slug: string) {
  return getGuides().find((guide) => guide.slug === slug) ?? null;
}
