import { cn } from "../../lib/cn";

/** Fixed-width HTTP method, so paths line up. Grey on purpose: colour is kept for severity. */
export function MethodBadge({ method, className }: { method: string | null | undefined; className?: string }) {
  const m = (method ?? "—").toUpperCase();
  return (
    <span
      className={cn(
        "inline-flex w-[3.4rem] shrink-0 justify-center rounded-md bg-surface-2 px-1 py-0.5 font-mono text-[11px] font-semibold text-fg",
        m === "—" && "text-subtle",
        className,
      )}
    >
      {m}
    </span>
  );
}
