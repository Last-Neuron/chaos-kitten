import type { ReactNode } from "react";

/** Minimal browser chrome around a product screenshot. */
export function BrowserFrame({ url, children, className = "" }: { url: string; children: ReactNode; className?: string }) {
  return (
    <div className={`overflow-hidden rounded-[22px] border border-line bg-float shadow-[0_30px_60px_-36px_rgb(28_34_51/0.5)] ${className}`}>
      <div className="flex items-center gap-3 border-b border-line bg-surface-2 px-4 py-2.5" aria-hidden="true">
        <div className="flex gap-1.5">
          <span className="size-2.5 rounded-full bg-line-strong" />
          <span className="size-2.5 rounded-full bg-line-strong" />
          <span className="size-2.5 rounded-full bg-line-strong" />
        </div>
        <div className="mx-auto w-full max-w-md truncate rounded-full bg-surface px-3 py-1 text-center font-mono text-[11px] text-subtle">
          {url}
        </div>
        <div className="w-10" />
      </div>
      {children}
    </div>
  );
}
