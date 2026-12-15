import { Sparkles, X } from "lucide-react";
import { useState } from "react";

import { REPO_URL } from "../../lib/env";
import { GithubIcon } from "../ui/GithubIcon";

const KEY = "chaos-kitten.demo-banner-dismissed";

function wasDismissed(): boolean {
  try {
    return window.sessionStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

/** Shown only in the static demo build (VITE_MOCK=1). */
export function DemoBanner() {
  const [hidden, setHidden] = useState(wasDismissed);
  if (hidden) return null;
  return (
    <div
      role="region"
      aria-label="Demo notice"
      className="relative border-b border-brand/25 bg-[linear-gradient(90deg,rgb(168_85_247/0.16),rgb(217_70_239/0.10)_55%,rgb(249_115_22/0.08))]"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-3 gap-y-1 py-2 pr-12 pl-4 text-[13px] sm:pl-6 lg:pl-8">
        <span className="inline-flex items-center gap-1.5 font-semibold text-fg">
          <Sparkles className="size-4 text-brand-strong" aria-hidden />
          Live demo — mock data
        </span>
        <span className="text-muted">
          Scans, findings and reports are simulated in your browser. Run it for real with{" "}
          <code className="rounded bg-surface-3/80 px-1 py-px font-mono text-[12px] text-fg">pip install chaos-kitten</code>.
        </span>
        <a
          href={REPO_URL}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1.5 font-medium text-brand-strong underline-offset-2 hover:underline"
        >
          <GithubIcon className="size-3.5" />
          Star on GitHub
        </a>
      </div>
      <button
        type="button"
        onClick={() => {
          try {
            window.sessionStorage.setItem(KEY, "1");
          } catch {
            /* ignore */
          }
          setHidden(true);
        }}
        className="absolute top-1/2 right-3 -translate-y-1/2 rounded-md p-1 text-muted hover:bg-surface-2 hover:text-fg"
        aria-label="Dismiss demo notice"
      >
        <X className="size-4" aria-hidden />
      </button>
    </div>
  );
}
