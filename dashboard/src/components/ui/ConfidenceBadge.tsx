import type { Confidence } from "../../api/types";
import { cn } from "../../lib/cn";
import { CONFIDENCE_META } from "../../lib/severity";

/** Confidence as a 3-step signal meter + label. */
export function ConfidenceBadge({ confidence, className }: { confidence: Confidence; className?: string }) {
  const meta = CONFIDENCE_META[confidence];
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs font-medium text-muted", className)} title={meta.description}>
      <span className="inline-flex items-end gap-[2px]" aria-hidden>
        {[1, 2, 3].map((n) => (
          <span
            key={n}
            className={cn("w-[3px] rounded-sm", n <= meta.bars ? "bg-brand-strong" : "bg-line-strong")}
            style={{ height: `${4 + n * 3}px` }}
          />
        ))}
      </span>
      {meta.label}
    </span>
  );
}
