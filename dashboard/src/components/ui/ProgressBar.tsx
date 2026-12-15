import { cn } from "../../lib/cn";

/** Accessible progress bar; `value` in 0..1, or null for indeterminate. */
export function ProgressBar({
  value,
  label,
  className,
  size = "md",
}: {
  value: number | null;
  label: string;
  className?: string;
  size?: "sm" | "md";
}) {
  const pct = value === null ? null : Math.round(Math.max(0, Math.min(1, value)) * 100);
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct ?? undefined}
      aria-valuetext={pct === null ? "In progress" : `${pct}%`}
      className={cn("relative w-full overflow-hidden rounded-full bg-surface-3", size === "sm" ? "h-1.5" : "h-2.5", className)}
    >
      {pct === null ? (
        <div className="brand-gradient absolute inset-y-0 w-1/3 rounded-full motion-safe:animate-[shimmer_1.4s_linear_infinite] motion-reduce:w-full motion-reduce:opacity-50" />
      ) : (
        <div className="brand-gradient h-full rounded-full transition-[width] duration-500 ease-out" style={{ width: `${pct}%` }} />
      )}
    </div>
  );
}
