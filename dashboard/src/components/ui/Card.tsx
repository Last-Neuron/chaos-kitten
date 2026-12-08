import type { ComponentProps, ReactNode } from "react";

import { cn } from "../../lib/cn";

export function Card({ className, ...rest }: ComponentProps<"section">) {
  return <section className={cn("card", className)} {...rest} />;
}

export function CardHeader({
  title,
  description,
  actions,
  icon,
  className,
  id,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  icon?: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 px-5 pt-4 pb-3", className)}>
      <div className="flex min-w-0 items-start gap-3">
        {icon ? <div className="mt-0.5 text-brand-strong">{icon}</div> : null}
        <div className="min-w-0">
          <h2 id={id} className="text-[15px] font-semibold tracking-tight text-fg">
            {title}
          </h2>
          {description ? <p className="mt-0.5 text-[13px] text-muted">{description}</p> : null}
        </div>
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function CardBody({ className, ...rest }: ComponentProps<"div">) {
  return <div className={cn("px-5 pb-5", className)} {...rest} />;
}
