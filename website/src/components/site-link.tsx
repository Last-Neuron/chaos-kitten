import Link from "next/link";
import type { ComponentProps } from "react";

/**
 * Paths served by static files that are not Next.js routes (the dashboard demo
 * SPA under /demo/). Linking to them with next/link would trigger RSC
 * prefetches that 404, so they get a plain full-page anchor instead.
 */
const STATIC_APP_PREFIXES = ["/demo/"];

export function isStaticApp(href: string) {
  return STATIC_APP_PREFIXES.some((prefix) => href.startsWith(prefix));
}

type SiteLinkProps = Omit<ComponentProps<"a">, "href"> & { href: string };

/** next/link for app routes, a plain anchor for static apps under /demo/. */
export function SiteLink({ href, ...props }: SiteLinkProps) {
  return isStaticApp(href) ? <a href={href} {...props} /> : <Link href={href} {...props} />;
}
