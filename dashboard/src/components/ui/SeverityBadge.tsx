import type { Severity } from "../../api/types";
import { cn } from "../../lib/cn";
import { SEVERITY_META } from "../../lib/severity";
import { SEVERITY_ICONS } from "./severityIcons";

/** Severity chip: colour, icon and text label (never colour alone). */
export function SeverityBadge({ severity, size = "sm", className }: { severity: Severity; size?: "sm" | "md"; className?: string }) {
  const meta = SEVERITY_META[severity];
  const Icon = SEVERITY_ICONS[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-full px-2 text-caption-1-semibold whitespace-nowrap",
        size === "sm" ? "py-0.5" : "py-1",
        meta.chip,
        className,
      )}
    >
      <Icon className="size-3 shrink-0" aria-hidden />
      {meta.label}
    </span>
  );
}
