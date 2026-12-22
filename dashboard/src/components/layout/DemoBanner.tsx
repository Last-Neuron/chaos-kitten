import { X } from "lucide-react";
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
    <div role="region" aria-label="Demo notice" className="relative mb-4 rounded-xl bg-surface-2">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 py-2 pr-11 pl-3.5 text-body-2-regular">
        <span className="font-semibold text-fg">Live demo with made-up data.</span>
        <span className="text-muted">
          Scans run in your browser and send nothing. For the real thing:{" "}
          <code className="font-mono text-caption-1-regular text-fg">pip install chaos-kitten</code>
        </span>
        <a href={REPO_URL} target="_blank" rel="noreferrer" className="link inline-flex items-center gap-1.5">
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
        className="absolute top-1.5 right-2 grid size-7 place-items-center rounded-md text-muted hover:bg-surface-3 hover:text-fg"
        aria-label="Dismiss demo notice"
      >
        <X className="size-4" aria-hidden />
      </button>
    </div>
  );
}
