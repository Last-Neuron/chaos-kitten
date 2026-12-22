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
  alt: "Chaos Kitten: API security testing that knocks things over before attackers do. An orange kitten pushes a vase off a panel of scan results.",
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
  /** Share image of 1200x630, when the page has its own. */
  image?: { url: string; alt: string };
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
  image,
}: PageMetadataInput): Metadata {
  const fullTitle = absoluteTitle ? title : `${title} · ${SITE_NAME}`;
  const images = [image ? { ...image, width: 1200, height: 630, type: "image/jpeg" } : OG_IMAGE];
  return {
    title: absoluteTitle ? { absolute: title } : title,
    description,
    alternates: { canonical: path },
    openGraph: { type, siteName: SITE_NAME, locale: "en_US", url: path, title: fullTitle, description, images },
    twitter: { card: "summary_large_image", title: fullTitle, description, images },
    ...(noindex ? { robots: { index: false, follow: true } } : {}),
  };
}
