import type { ReactNode } from "react";

import { cn } from "../../lib/cn";

export function EmptyState({
  title,
  description,
  icon,
  art,
  actions,
  className,
  compact = false,
}: {
  title: ReactNode;
  description?: ReactNode;
  icon?: ReactNode;
  /** A drawing in place of the icon, for the states where the kitten has something to say. */
  art?: ReactNode;
  actions?: ReactNode;
  className?: string;
  compact?: boolean;
}) {
  return (
    <div className={cn("flex flex-col items-center text-center", compact ? "px-4 py-10" : "px-6 py-14", className)}>
      {art ? <div className="mb-5">{art}</div> : null}
      {icon && !art ? <div className="mb-4 grid size-12 place-items-center rounded-full bg-surface-2 text-fg">{icon}</div> : null}
      <h3 className="text-headline-semibold">{title}</h3>
      {description ? <div className="mt-1 max-w-md text-body-regular text-balance text-muted">{description}</div> : null}
      {actions ? <div className="mt-5 flex flex-wrap justify-center gap-2">{actions}</div> : null}
    </div>
  );
}
