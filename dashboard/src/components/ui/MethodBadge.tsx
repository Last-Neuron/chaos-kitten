import { cn } from "../../lib/cn";

const METHOD_TONES: Record<string, string> = {
  GET: "text-sky-600 bg-sky-500/10 ring-sky-500/30 dark:text-sky-300",
  POST: "text-emerald-700 bg-emerald-500/10 ring-emerald-500/30 dark:text-emerald-300",
  PUT: "text-amber-700 bg-amber-500/10 ring-amber-500/30 dark:text-amber-300",
  PATCH: "text-violet-700 bg-violet-500/10 ring-violet-500/30 dark:text-violet-300",
  DELETE: "text-rose-700 bg-rose-500/10 ring-rose-500/30 dark:text-rose-300",
};

/** Fixed-width HTTP method tag so paths line up in tables. */
export function MethodBadge({ method, className }: { method: string | null | undefined; className?: string }) {
  const m = (method ?? "—").toUpperCase();
  return (
    <span
      className={cn(
        "inline-flex w-[3.6rem] shrink-0 justify-center rounded-md px-1 py-0.5 font-mono text-[11px] font-semibold ring-1 ring-inset",
        METHOD_TONES[m] ?? "bg-surface-3 text-muted ring-line-strong",
        className,
      )}
    >
      {m}
    </span>
  );
}
