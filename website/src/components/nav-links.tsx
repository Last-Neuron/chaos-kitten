"use client";

import { usePathname } from "next/navigation";

import type { NavLink } from "@/lib/site";

import { SiteLink } from "./site-link";

function normalize(path: string) {
  return path.endsWith("/") ? path : `${path}/`;
}

/** True when `href` is the current page or a section the current page belongs to. */
export function isActive(pathname: string | null, href: string) {
  if (!pathname || href.includes("#")) return false;
  const current = normalize(pathname);
  const target = normalize(href);
  return target === "/" ? current === "/" : current.startsWith(target);
}

export function NavLinks({ links }: { links: readonly NavLink[] }) {
  const pathname = usePathname();
  return (
    <ul className="flex items-center gap-1">
      {links.map((link) => {
        const active = isActive(pathname, link.href);
        return (
          <li key={link.href}>
            <SiteLink
              href={link.href}
              aria-current={active ? "page" : undefined}
              className={`block rounded-full px-4 py-2 text-[15px] font-semibold whitespace-nowrap transition-colors ${
                active ? "bg-accent text-on-accent" : "text-muted hover:bg-surface-2 hover:text-fg"
              }`}
            >
              {link.label}
            </SiteLink>
          </li>
        );
      })}
    </ul>
  );
}
