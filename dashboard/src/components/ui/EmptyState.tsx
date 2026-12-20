import type { ReactNode } from "react";

import { cn } from "../../lib/cn";

export function EmptyState({
  title,
  description,
  icon,
  actions,
  className,
  compact = false,
}: {
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  actions?: ReactNode;
  className?: string;
  compact?: boolean;
}) {
  return (
    <div className={cn("flex flex-col items-center text-center", compact ? "px-4 py-8" : "px-6 py-14", className)}>
      {icon ? (
        <div className="mb-4 grid size-14 place-items-center rounded-2xl border border-line bg-surface-2 text-2xl text-brand-strong">
          {icon}
        </div>
      ) : null}
      <h3 className="text-base font-semibold tracking-tight">{title}</h3>
      {description ? <div className="mt-1.5 max-w-md text-sm text-balance text-muted">{description}</div> : null}
      {actions ? <div className="mt-5 flex flex-wrap justify-center gap-2">{actions}</div> : null}
    </div>
  );
}
