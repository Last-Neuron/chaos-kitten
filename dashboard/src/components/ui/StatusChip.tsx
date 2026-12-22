import { Ban, CircleCheck, CircleDashed, CircleX, Hourglass, type LucideIcon } from "lucide-react";

import { SpinnerGlyph } from "@/components/base/spinner/spinner";

import type { ScanStatus } from "../../api/types";
import { cn } from "../../lib/cn";
import { STATUS_META, type StatusTone } from "../../lib/severity";

const ICONS: Record<Exclude<ScanStatus, "running">, LucideIcon> = {
  pending: Hourglass,
  completed: CircleCheck,
  incomplete: CircleDashed,
  failed: CircleX,
  cancelled: Ban,
};

const ICON_TONES: Record<StatusTone, string> = {
  brand: "text-fg",
  success: "text-ok",
  warning: "text-warn",
  danger: "text-danger",
  neutral: "text-subtle",
};

/** Scan status: a grey chip whose icon carries the state, so it never competes with severity. */
export function StatusChip({ status, className }: { status: ScanStatus; className?: string }) {
  const meta = STATUS_META[status];
  const Icon = status === "running" ? null : ICONS[status];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full bg-surface-2 px-2 py-1 text-caption-1-medium whitespace-nowrap text-fg",
        className,
      )}
      title={meta.description}
    >
      {Icon ? <Icon className={cn("size-3.5", ICON_TONES[meta.tone])} aria-hidden /> : <SpinnerGlyph size="sm" className="scale-90" />}
      {meta.label}
    </span>
  );
}
