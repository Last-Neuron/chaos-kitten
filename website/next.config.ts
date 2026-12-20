import { existsSync } from "node:fs";
import path from "node:path";

import type { NextConfig } from "next";

/**
 * /demo/ is either the dashboard's static mock build, copied to public/demo/ by
 * scripts/copy-demo.mjs before every build, or — when that build is not
 * available — the fallback page in src/app/(marketing)/demo/page.fallback.tsx.
 * The fallback is only registered as a route (via the "fallback.tsx" page
 * extension) when public/demo/index.html is absent, so the two never collide.
 */
const hasDashboardDemo = existsSync(path.join(process.cwd(), "public", "demo", "index.html"));

const nextConfig: NextConfig = {
  // Fully static site: `next build` writes plain HTML/CSS/JS to out/.
  output: "export",
  // /docs/x/ -> out/docs/x/index.html; also required for the relative asset
  // URLs of the dashboard demo under /demo/.
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  reactStrictMode: true,
  pageExtensions: hasDashboardDemo ? ["tsx", "ts"] : ["tsx", "ts", "fallback.tsx"],
};

export default nextConfig;
