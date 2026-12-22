import { SEVERITIES, type Severity } from "../../api/types";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { SEVERITY_META } from "../../lib/severity";
import { SEVERITY_ICONS } from "./severityIcons";

const TILES: Record<Severity, string> = {
  critical: "bg-sev-critical-tile",
  high: "bg-sev-high-tile",
  medium: "bg-sev-medium-tile",
  low: "bg-sev-low-tile",
  info: "bg-sev-info-tile",
};

/** The five severity counts in one row; each one toggles that severity in the findings filter. */
export function SeverityStrip({
  counts,
  selected,
  onToggle,
}: {
  counts: Record<Severity, number>;
  selected: readonly Severity[];
  onToggle: (severity: Severity) => void;
}) {
  return (
    <div role="group" aria-label="Filter findings by severity" className="grid grid-cols-2 gap-3 sm:grid-cols-5">
      {SEVERITIES.map((s) => {
        const Icon = SEVERITY_ICONS[s];
        const pressed = selected.includes(s);
        return (
          <button
            key={s}
            type="button"
            aria-pressed={pressed}
            onClick={() => {
              onToggle(s);
            }}
            className={cn(
              "tile flex cursor-pointer items-center justify-between gap-2 px-4 py-3.5 text-left ring-ink transition-[translate,box-shadow] outline-none first:col-span-2 hover:-translate-y-0.5 focus-visible:ring-2 focus-visible:ring-offset-2 sm:flex-col sm:items-start sm:gap-1 sm:first:col-span-1",
              TILES[s],
              pressed && "ring-[2.5px] ring-inset",
            )}
          >
            <span className="inline-flex items-center gap-1.5 text-body-semibold">
              <Icon className="size-4" aria-hidden />
              {SEVERITY_META[s].label}
            </span>
            <span className={cn("text-[34px] leading-none font-semibold tracking-[-0.02em] tabular-nums", counts[s] === 0 && "opacity-65")}>
              {formatNumber(counts[s])}
            </span>
          </button>
        );
      })}
    </div>
  );
}
