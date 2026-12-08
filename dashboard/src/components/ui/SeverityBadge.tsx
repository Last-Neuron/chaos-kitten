import type { Severity } from "../../api/types";
import { cn } from "../../lib/cn";
import { SEVERITY_META } from "../../lib/severity";
import { SEVERITY_ICONS } from "./severityIcons";

/** Severity chip: coloured icon + text label (never colour alone). */
export function SeverityBadge({ severity, size = "sm", className }: { severity: Severity; size?: "sm" | "md"; className?: string }) {
  const meta = SEVERITY_META[severity];
  const Icon = SEVERITY_ICONS[severity];
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md font-semibold whitespace-nowrap text-fg ring-1 ring-inset",
        size === "sm" ? "px-1.5 py-0.5 text-[11.5px]" : "px-2 py-1 text-xs",
        meta.chip,
        className,
      )}
    >
      <Icon className={size === "sm" ? "size-3" : "size-3.5"} style={{ color: meta.color }} aria-hidden />
      {meta.label}
    </span>
  );
}
