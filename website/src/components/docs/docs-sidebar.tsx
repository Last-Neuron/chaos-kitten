import Link from "next/link";

import type { NavItem } from "@/lib/docs";

function containsHref(items: NavItem[], href: string): boolean {
  return items.some((item) =>
    item.type === "doc" ? item.href === href : item.href === href || containsHref(item.items, href),
  );
}

function linkClass(active: boolean) {
  return `block rounded-full px-3 py-1.5 text-[15px] transition-colors ${
    active ? "bg-accent font-semibold text-on-accent" : "text-muted hover:bg-surface-2 hover:text-fg"
  }`;
}

function Items({ items, current, depth }: { items: NavItem[]; current: string; depth: number }) {
  return (
    <ul className={depth >= 2 ? "mt-1 ml-3 space-y-0.5 border-l border-line pl-2" : "space-y-0.5"}>
      {items.map((item) =>
        item.type === "doc" ? (
          <li key={item.href}>
            <Link href={item.href} aria-current={item.href === current ? "page" : undefined} className={linkClass(item.href === current)}>
              {item.title}
            </Link>
          </li>
        ) : (
          <li key={`section-${item.title}`} className={depth === 0 ? "pt-5" : "pt-2"}>
            {item.href ? (
              <Link
                href={item.href}
                aria-current={item.href === current ? "page" : undefined}
                className={`block px-3 pb-1 text-[13px] font-semibold ${
                  item.href === current ? "text-fg" : "text-fg hover:text-fg"
                }`}
              >
                {item.title}
              </Link>
            ) : (
              <p className={`px-3 pb-1 text-[13px] font-semibold ${containsHref(item.items, current) ? "text-fg" : "text-subtle"}`}>
                {item.title}
              </p>
            )}
            <Items items={item.items} current={current} depth={depth + 1} />
          </li>
        ),
      )}
    </ul>
  );
}

export function DocsSidebar({ nav, current }: { nav: NavItem[]; current: string }) {
  return (
    <nav aria-label="Documentation">
      <ul className="space-y-0.5">
        <li>
          <Link href="/docs/" aria-current={current === "/docs/" ? "page" : undefined} className={linkClass(current === "/docs/")}>
            Overview
          </Link>
        </li>
      </ul>
      <Items items={nav.filter((item) => !(item.type === "doc" && item.href === "/docs/"))} current={current} depth={0} />
    </nav>
  );
}
