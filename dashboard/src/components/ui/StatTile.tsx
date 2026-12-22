import type { ReactNode } from "react";

import { cn } from "../../lib/cn";

const TONES = { sky: "bg-tile-sky", mint: "bg-tile-mint", lemon: "bg-tile-lemon", coral: "bg-tile-coral" } as const;

/** A headline number on a solid tile. */
export function StatTile({
  label,
  value,
  sublabel,
  icon,
  tone,
  className,
}: {
  label: string;
  value: ReactNode;
  sublabel?: ReactNode;
  icon?: ReactNode;
  tone: keyof typeof TONES;
  className?: string;
}) {
  return (
    <div className={cn("tile flex min-h-[132px] min-w-0 flex-col px-4 py-4 sm:px-5", TONES[tone], className)}>
      <div className="flex items-center gap-2 text-body-semibold">
        {icon}
        {label}
      </div>
      <div className="mt-1 text-[38px] leading-tight font-semibold tracking-[-0.02em] tabular-nums">{value}</div>
      {sublabel ? <div className="mt-auto pt-1 text-body-2-medium text-muted">{sublabel}</div> : null}
    </div>
  );
}
