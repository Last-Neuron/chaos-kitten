import { Info } from "lucide-react";

/** Shown on /docs and every docs page while docs/ is being rewritten for 1.0. */
export function DocsRewriteNotice({ className = "" }: { className?: string }) {
  return (
    <div
      role="note"
      className={`flex gap-3 rounded-[18px] bg-surface-2 px-4 py-3 text-sm leading-6 text-muted ${className}`}
    >
      <Info className="mt-0.5 size-4 shrink-0 text-fg" aria-hidden="true" />
      <p>
        The documentation is being rewritten for 1.0. Some pages still describe 0.x behavior; when in doubt,{" "}
        <code className="rounded bg-surface-2 px-1 font-mono text-[13px] whitespace-nowrap text-fg">chaos-kitten --help</code> is authoritative.
      </p>
    </div>
  );
}
