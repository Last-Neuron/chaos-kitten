import { ChevronDown } from "lucide-react";
import type { ReactNode } from "react";

import type { NavItem } from "@/lib/docs";
import type { TocItem } from "@/lib/markdown";

import { DocsSidebar } from "./docs-sidebar";
import { DocsToc } from "./docs-toc";

type DocsShellProps = {
  nav: NavItem[];
  current: string;
  toc?: TocItem[];
  children: ReactNode;
};

/** Three-column docs layout: sidebar, article, in-page TOC (wide screens). */
export function DocsShell({ nav, current, toc = [], children }: DocsShellProps) {
  const hasToc = toc.length >= 2;
  return (
    <div
      className={`container-page grid gap-x-10 pt-8 pb-20 lg:grid-cols-[14.5rem_minmax(0,1fr)] lg:pt-12 ${
        hasToc ? "xl:grid-cols-[14.5rem_minmax(0,1fr)_12.5rem]" : ""
      }`}
    >
      <aside className="hidden lg:block">
        <div className="sticky top-24 -ml-3 max-h-[calc(100dvh-7.5rem)] overflow-y-auto pr-2 pb-8">
          <DocsSidebar nav={nav} current={current} />
        </div>
      </aside>
      <div className="min-w-0">
        <details className="group mb-8 rounded-xl border border-line bg-surface lg:hidden">
          <summary className="flex cursor-pointer list-none items-center justify-between px-4 py-3 text-sm font-medium [&::-webkit-details-marker]:hidden">
            Documentation menu
            <ChevronDown className="size-4 text-subtle transition-transform group-open:rotate-180" aria-hidden="true" />
          </summary>
          <div className="border-t border-line px-1 py-3">
            <DocsSidebar nav={nav} current={current} />
          </div>
        </details>
        {children}
      </div>
      {hasToc ? (
        <aside className="hidden xl:block">
          <div className="sticky top-24 max-h-[calc(100dvh-7.5rem)] overflow-y-auto pb-8">
            <DocsToc items={toc} />
          </div>
        </aside>
      ) : null}
    </div>
  );
}
