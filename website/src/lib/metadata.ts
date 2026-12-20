import type { Metadata } from "next";

import { SITE_NAME } from "./site";

/**
 * The share card (app/opengraph-image.png, rendered by scripts/og-image.mjs).
 * Listed explicitly because a page-level `openGraph` object replaces the one
 * inherited from the root segment, including file-convention images.
 */
export const OG_IMAGE = {
  url: "/opengraph-image.png",
  width: 1200,
  height: 630,
  alt: "Chaos Kitten, the open-source security scanner for the agentic era: REST and GraphQL APIs, MCP servers and LLM endpoints, shown next to its HTML report of the bundled lab.",
  type: "image/png",
};

type PageMetadataInput = {
  title: string;
  description: string;
  /** Path with trailing slash, e.g. "/compare/". */
  path: string;
  type?: "website" | "article";
  noindex?: boolean;
  /** Use the title as-is (no " · Chaos Kitten" suffix), e.g. for the home page. */
  absoluteTitle?: boolean;
};

/**
 * Per-page metadata with canonical URL and matching Open Graph / Twitter
 * fields (title, description, share image).
 */
export function pageMetadata({
  title,
  description,
  path,
  type = "website",
  noindex = false,
  absoluteTitle = false,
}: PageMetadataInput): Metadata {
  const fullTitle = absoluteTitle ? title : `${title} · ${SITE_NAME}`;
  return {
    title: absoluteTitle ? { absolute: title } : title,
    description,
    alternates: { canonical: path },
    openGraph: { type, siteName: SITE_NAME, locale: "en_US", url: path, title: fullTitle, description, images: [OG_IMAGE] },
    twitter: { card: "summary_large_image", title: fullTitle, description, images: [OG_IMAGE] },
    ...(noindex ? { robots: { index: false, follow: true } } : {}),
  };
}
