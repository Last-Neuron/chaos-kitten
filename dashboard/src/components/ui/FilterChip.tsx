import type { ReactNode } from "react";

import { cn } from "../../lib/cn";

/** Toggle chip for facet filters (aria-pressed). */
export function FilterChip({
  pressed,
  onClick,
  children,
  count,
  className,
}: {
  pressed: boolean;
  onClick: () => void;
  children: ReactNode;
  count?: number;
  className?: string;
}) {
  return (
    <button
      type="button"
      aria-pressed={pressed}
      onClick={onClick}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[13px] font-medium whitespace-nowrap transition-colors",
        pressed
          ? "border-brand/60 bg-brand/15 text-fg"
          : "border-line-strong bg-surface text-muted hover:border-subtle hover:text-fg",
        className,
      )}
    >
      {children}
      {count !== undefined ? <span className={cn("tabular-nums", pressed ? "text-brand-strong" : "text-subtle")}>{count}</span> : null}
    </button>
  );
}
