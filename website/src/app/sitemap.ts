import type { MetadataRoute } from "next";

import { getAllDocs } from "@/lib/docs";
import { SITE_URL } from "@/lib/site";

export const dynamic = "force-static";

const STATIC_ROUTES: Array<{ path: string; priority: number; changeFrequency: "weekly" | "monthly" | "yearly" }> = [
  { path: "/", priority: 1, changeFrequency: "weekly" },
  { path: "/docs/", priority: 0.9, changeFrequency: "weekly" },
  { path: "/compare/", priority: 0.7, changeFrequency: "monthly" },
  { path: "/demo/", priority: 0.6, changeFrequency: "monthly" },
  { path: "/changelog/", priority: 0.6, changeFrequency: "weekly" },
  { path: "/security/", priority: 0.4, changeFrequency: "yearly" },
  { path: "/privacy/", priority: 0.2, changeFrequency: "yearly" },
  { path: "/terms/", priority: 0.2, changeFrequency: "yearly" },
];

export default function sitemap(): MetadataRoute.Sitemap {
  const lastModified = new Date();
  const docs = getAllDocs()
    .filter((doc) => doc.slug.length > 0)
    .map((doc) => ({ url: `${SITE_URL}${doc.href}`, lastModified, changeFrequency: "weekly" as const, priority: 0.8 }));
  return [
    ...STATIC_ROUTES.map((route) => ({ url: `${SITE_URL}${route.path}`, lastModified, changeFrequency: route.changeFrequency, priority: route.priority })),
    ...docs,
  ];
}
