import { Check, CircleStop, LoaderCircle, X } from "lucide-react";

import { cn } from "../../lib/cn";
import { formatDuration } from "../../lib/format";
import { phaseLabel, type PhaseState } from "../../lib/progress";

export function PhaseStepper({ phases, className }: { phases: PhaseState[]; className?: string }) {
  return (
    <ol className={cn("flex flex-wrap items-center gap-x-1 gap-y-2", className)} aria-label="Scan phases">
      {phases.map((p, i) => {
        const status =
          p.status === "done"
            ? "completed"
            : p.status === "running"
              ? "in progress"
              : p.status === "error"
                ? "failed"
                : p.status === "stopped"
                  ? "stopped by a cancel"
                  : "not started";
        return (
          <li key={p.name} className="flex items-center gap-1">
            {i > 0 ? <span aria-hidden className={cn("h-px w-3", p.status === "pending" ? "bg-line-strong" : "bg-subtle")} /> : null}
            <span
              className={cn(
                "inline-flex items-center gap-1.5 rounded-md px-1.5 py-1 text-caption-1-regular font-medium",
                p.status === "done" && "text-fg",
                p.status === "running" && "bg-accent-600 text-accent-contrast",
                p.status === "error" && "bg-danger/8 text-danger",
                p.status === "stopped" && "text-muted",
                p.status === "pending" && "text-subtle",
              )}
              title={p.error ?? undefined}
            >
              {p.status === "done" ? <Check className="size-3.5" aria-hidden /> : null}
              {p.status === "running" ? <LoaderCircle className="size-3.5 motion-safe:animate-spin" aria-hidden /> : null}
              {p.status === "error" ? <X className="size-3.5" aria-hidden /> : null}
              {p.status === "stopped" ? <CircleStop className="size-3.5" aria-hidden /> : null}
              {p.status === "pending" ? <span aria-hidden className="size-1.5 rounded-full bg-line-strong" /> : null}
              {phaseLabel(p.name)}
              {p.durationS !== null && p.status !== "running" ? (
                <span className="text-subtle tabular-nums">{formatDuration(p.durationS)}</span>
              ) : null}
              <span className="sr-only">— {status}</span>
            </span>
          </li>
        );
      })}
    </ol>
  );
}
