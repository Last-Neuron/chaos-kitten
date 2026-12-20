"use client";

import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

import type { InstallMethod } from "@/lib/site";

import { Command } from "../command";

type QuickStartProps = {
  methods: readonly InstallMethod[];
  /** Shown under the install step while the release is not on the package index yet. */
  preRelease?: { text: string; command: string } | null;
  /** Steps after installing (server-rendered). */
  children: ReactNode;
};

/** Install-method tabs (WAI-ARIA tabs pattern: arrow keys, Home/End). */
export function QuickStart({ methods, preRelease = null, children }: QuickStartProps) {
  const [active, setActive] = useState(0);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const baseId = useId();
  const method = methods[active];

  function focusTab(index: number) {
    const next = (index + methods.length) % methods.length;
    setActive(next);
    tabRefs.current[next]?.focus();
  }

  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.key === "ArrowRight") focusTab(active + 1);
    else if (event.key === "ArrowLeft") focusTab(active - 1);
    else if (event.key === "Home") focusTab(0);
    else if (event.key === "End") focusTab(methods.length - 1);
    else return;
    event.preventDefault();
  }

  return (
    <div className="card overflow-hidden text-left">
      <div className="flex items-center justify-between gap-3 border-b border-line px-3 pt-4 sm:px-5">
        <p className="hidden pb-3 text-sm font-semibold text-fg sm:block">Quick start</p>
        <div role="tablist" aria-label="Install method" className="-mb-px flex gap-1 overflow-x-auto" onKeyDown={onKeyDown}>
          {methods.map((item, index) => (
            <button
              key={item.id}
              ref={(node) => {
                tabRefs.current[index] = node;
              }}
              type="button"
              role="tab"
              id={`${baseId}-tab-${item.id}`}
              aria-selected={index === active}
              aria-controls={`${baseId}-panel`}
              tabIndex={index === active ? 0 : -1}
              onClick={() => setActive(index)}
              className={`border-b-2 px-2.5 pb-3 text-[13px] font-medium whitespace-nowrap transition-colors ${
                index === active ? "border-brand text-fg" : "border-transparent text-subtle hover:text-fg"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>
      <ol className="space-y-5 p-5">
        <li
          id={`${baseId}-panel`}
          role="tabpanel"
          aria-labelledby={`${baseId}-tab-${method.id}`}
          className="grid grid-cols-[1.75rem_1fr] gap-x-3"
        >
          <span className="flex size-7 items-center justify-center rounded-full bg-brand-soft text-xs font-semibold text-brand-strong" aria-hidden="true">
            1
          </span>
          <div className="min-w-0">
            <p className="text-sm font-medium text-fg">Install</p>
            <Command command={method.command} label={`Copy ${method.label} install command`} className="mt-2" />
            <p className="mt-2 text-[13px] leading-5 text-muted">{method.note}</p>
            {preRelease ? (
              <div className="mt-3 rounded-xl border border-brand-line bg-brand-soft/40 p-3">
                <p className="text-[13px] leading-5 text-fg">{preRelease.text}</p>
                <Command command={preRelease.command} label="Copy install-from-clone command" className="mt-2" />
              </div>
            ) : null}
          </div>
        </li>
        {children}
      </ol>
    </div>
  );
}

/** A numbered step inside the quick-start card (server-renderable). */
export function QuickStartStep({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="grid grid-cols-[1.75rem_1fr] gap-x-3">
      <span className="flex size-7 items-center justify-center rounded-full bg-brand-soft text-xs font-semibold text-brand-strong" aria-hidden="true">
        {n}
      </span>
      <div className="min-w-0">
        <p className="text-sm font-medium text-fg">{title}</p>
        {children}
      </div>
    </li>
  );
}
