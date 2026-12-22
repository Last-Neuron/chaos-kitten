"use client";

import { ArrowUpRight, Menu, X } from "lucide-react";
import { usePathname } from "next/navigation";
import { useEffect, useId, useRef, useState } from "react";

import type { NavLink } from "@/lib/site";

import { isActive } from "./nav-links";
import { SiteLink } from "./site-link";

type MobileMenuProps = {
  links: readonly NavLink[];
  repoUrl: string;
};

export function MobileMenu({ links, repoUrl }: MobileMenuProps) {
  const [open, setOpen] = useState(false);
  const pathname = usePathname();
  const panelId = useId();
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    // Move focus into the menu, close on Escape / outside click, and give
    // focus back to the toggle when the menu is dismissed with the keyboard.
    panelRef.current?.querySelector<HTMLElement>("a")?.focus();
    const button = buttonRef.current;
    function onKey(event: KeyboardEvent) {
      if (event.key === "Escape") {
        setOpen(false);
        button?.focus();
      }
    }
    function onPointer(event: PointerEvent) {
      const target = event.target as Node;
      if (!panelRef.current?.contains(target) && !button?.contains(target)) setOpen(false);
    }
    function onResize() {
      if (window.matchMedia("(min-width: 1024px)").matches) setOpen(false);
    }
    document.addEventListener("keydown", onKey);
    document.addEventListener("pointerdown", onPointer);
    window.addEventListener("resize", onResize);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("pointerdown", onPointer);
      window.removeEventListener("resize", onResize);
    };
  }, [open]);

  return (
    <div className="lg:hidden">
      <button
        ref={buttonRef}
        type="button"
        className="inline-flex size-10 items-center justify-center rounded-full text-fg transition-colors hover:bg-surface-2"
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={open ? "Close menu" : "Open menu"}
        onClick={() => setOpen((value) => !value)}
      >
        {open ? <X className="size-5" aria-hidden="true" /> : <Menu className="size-5" aria-hidden="true" />}
      </button>
      <div
        ref={panelRef}
        id={panelId}
        hidden={!open}
        className="absolute inset-x-0 top-full mt-2 max-h-[calc(100dvh-6.5rem)] overflow-y-auto rounded-[28px] border border-line bg-float shadow-xl"
      >
        <nav aria-label="Mobile" className="p-3">
          <ul className="flex flex-col">
            {links.map((link) => {
              const active = isActive(pathname, link.href);
              return (
                <li key={link.href}>
                  <SiteLink
                    href={link.href}
                    aria-current={active ? "page" : undefined}
                    onClick={() => setOpen(false)}
                    className={`flex rounded-2xl px-4 py-3 text-base font-medium hover:bg-surface-2 ${
                      active ? "text-fg" : "text-muted"
                    }`}
                  >
                    {link.label}
                  </SiteLink>
                </li>
              );
            })}
            <li className="mt-1 border-t border-line pt-1">
              <a
                href={repoUrl}
                rel="noopener noreferrer"
                className="flex items-center gap-1.5 rounded-2xl px-4 py-3 text-base font-medium text-muted hover:bg-surface-2"
              >
                GitHub <ArrowUpRight className="size-4" aria-hidden="true" />
              </a>
            </li>
          </ul>
        </nav>
      </div>
    </div>
  );
}
