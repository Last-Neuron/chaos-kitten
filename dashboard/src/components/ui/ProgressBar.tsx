import { ProgressBar as BoardProgressBar } from "@/components/base/progress/progress";

/** Accessible progress bar; `value` in 0..1, or null for indeterminate. */
export function ProgressBar({ value, label, className }: { value: number | null; label: string; className?: string }) {
  return (
    <BoardProgressBar
      aria-label={label}
      value={value === null ? 0 : Math.round(Math.max(0, Math.min(1, value)) * 100)}
      isIndeterminate={value === null}
      size="md"
      {...(className ? { className } : {})}
    />
  );
}
