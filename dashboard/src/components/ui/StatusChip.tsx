import { Ban, CircleCheck, CircleDashed, CircleX, Hourglass, LoaderCircle, type LucideIcon } from "lucide-react";

import type { ScanStatus } from "../../api/types";
import { cn } from "../../lib/cn";
import { STATUS_META } from "../../lib/severity";
import { TONES } from "./styles";

const ICONS: Record<ScanStatus, LucideIcon> = {
  pending: Hourglass,
  running: LoaderCircle,
  completed: CircleCheck,
  incomplete: CircleDashed,
  failed: CircleX,
  cancelled: Ban,
};

export function StatusChip({ status, className }: { status: ScanStatus; className?: string }) {
  const meta = STATUS_META[status];
  const Icon = ICONS[status];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap ring-1 ring-inset",
        TONES[meta.tone],
        className,
      )}
      title={meta.description}
    >
      <Icon className={cn("size-3.5", status === "running" && "motion-safe:animate-spin")} aria-hidden />
      {meta.label}
    </span>
  );
}
