import type { MetadataRoute } from "next";

import { getAllDocs } from "@/lib/docs";
import { getGuides } from "@/lib/learn";
import { SITE_URL } from "@/lib/site";

export const dynamic = "force-static";

const STATIC_ROUTES: Array<{ path: string; priority: number; changeFrequency: "weekly" | "monthly" | "yearly" }> = [
  { path: "/", priority: 1, changeFrequency: "weekly" },
  { path: "/docs/", priority: 0.9, changeFrequency: "weekly" },
  { path: "/learn/", priority: 0.8, changeFrequency: "monthly" },
  { path: "/compare/", priority: 0.7, changeFrequency: "monthly" },
  { path: "/demo/", priority: 0.6, changeFrequency: "monthly" },
  { path: "/changelog/", priority: 0.6, changeFrequency: "weekly" },
  { path: "/security/", priority: 0.4, changeFrequency: "yearly" },
  { path: "/privacy/", priority: 0.2, changeFrequency: "yearly" },
  { path: "/terms/", priority: 0.2, changeFrequency: "yearly" },
];

export default function sitemap(): MetadataRoute.Sitemap {
  // No `lastModified` for pages without a real date: the build time is not one,
  // and search engines stop trusting a sitemap whose dates always say "now".
  const guides = getGuides().map((guide) => ({ url: `${SITE_URL}${guide.href}`, lastModified: guide.updated, changeFrequency: "monthly" as const, priority: 0.8 }));
  const docs = getAllDocs()
    .filter((doc) => doc.slug.length > 0)
    .map((doc) => ({ url: `${SITE_URL}${doc.href}`, changeFrequency: "weekly" as const, priority: 0.8 }));
  return [
    ...STATIC_ROUTES.map((route) => ({ url: `${SITE_URL}${route.path}`, changeFrequency: route.changeFrequency, priority: route.priority })),
    ...guides,
    ...docs,
  ];
}
