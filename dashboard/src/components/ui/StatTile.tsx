import type { ReactNode } from "react";

import { cn } from "../../lib/cn";

/**
 * A headline number. Optional `accent` is a CSS colour for the left rule;
 * when `onClick` is given the whole tile is a toggle button (e.g. filter).
 */
export function StatTile({
  label,
  value,
  sublabel,
  icon,
  accent,
  onClick,
  pressed,
  className,
}: {
  label: string;
  value: ReactNode;
  sublabel?: ReactNode;
  icon?: ReactNode;
  accent?: string;
  onClick?: () => void;
  pressed?: boolean;
  className?: string;
}) {
  const body = (
    <>
      {accent ? <span aria-hidden className="absolute inset-y-3 left-0 w-[3px] rounded-r-full" style={{ background: accent }} /> : null}
      <div className="flex items-center justify-between gap-2">
        <span className="text-[12.5px] font-medium text-muted">{label}</span>
        {icon ? <span className="text-subtle">{icon}</span> : null}
      </div>
      <div className="mt-1.5 text-[26px] leading-none font-semibold tracking-tight tabular-nums">{value}</div>
      {sublabel ? <div className="mt-1.5 text-xs text-subtle">{sublabel}</div> : null}
    </>
  );
  const base = cn("card relative block overflow-hidden px-4 py-3.5 text-left", className);
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-pressed={pressed}
        className={cn(base, "transition-colors hover:border-line-strong", pressed && "border-brand ring-1 ring-brand/50")}
      >
        {body}
      </button>
    );
  }
  return <div className={base}>{body}</div>;
}
