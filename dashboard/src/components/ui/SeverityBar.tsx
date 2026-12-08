import type { Severity } from "../../api/types";
import { cn } from "../../lib/cn";
import { SEVERITY_META, SEVERITY_ORDER, totalFindings } from "../../lib/severity";

/**
 * Stacked severity bar. 2px surface gaps between segments, rounded ends,
 * hover tooltip per segment, and a full text summary for assistive tech.
 */
export function SeverityBar({
  counts,
  className,
  height = "h-2",
  emptyLabel = "No findings",
}: {
  counts: Partial<Record<Severity, number>>;
  className?: string;
  height?: string;
  emptyLabel?: string;
}) {
  const total = totalFindings(counts);
  const summary =
    total === 0
      ? emptyLabel
      : SEVERITY_ORDER.filter((s) => (counts[s] ?? 0) > 0)
          .map((s) => `${counts[s] ?? 0} ${SEVERITY_META[s].label.toLowerCase()}`)
          .join(", ");
  return (
    <div role="img" aria-label={summary} className={cn("flex w-full gap-[2px] overflow-hidden rounded-full", height, className)}>
      {total === 0 ? (
        <span className="h-full w-full rounded-full bg-surface-3" />
      ) : (
        SEVERITY_ORDER.filter((s) => (counts[s] ?? 0) > 0).map((s) => (
          <span
            key={s}
            title={`${SEVERITY_META[s].label}: ${counts[s] ?? 0}`}
            className="sev-seg h-full first:rounded-l-full last:rounded-r-full"
            style={{ flexGrow: counts[s] ?? 0, flexBasis: 0, minWidth: 4, background: SEVERITY_META[s].color }}
          />
        ))
      )}
    </div>
  );
}
