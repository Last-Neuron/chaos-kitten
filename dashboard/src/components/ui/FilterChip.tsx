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
        "inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-full border px-3 text-body-2-medium whitespace-nowrap transition-colors outline-none focus-visible:ring-2 focus-visible:ring-border-focus-ring focus-visible:ring-offset-2",
        pressed
          ? "border-transparent bg-accent-600 text-accent-contrast"
          : "border-border-button-default bg-background-primary-default text-muted hover:border-border-button-hover hover:text-fg",
        className,
      )}
    >
      {children}
      {count !== undefined ? <span className={cn("tabular-nums", pressed ? "opacity-75" : "text-subtle")}>{count}</span> : null}
    </button>
  );
}
