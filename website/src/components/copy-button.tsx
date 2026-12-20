"use client";

import { Check, Copy } from "lucide-react";
import { useEffect, useRef, useState } from "react";

type CopyButtonProps = {
  text: string;
  /** Accessible name, e.g. "Copy install command". */
  label?: string;
  className?: string;
  /** "dark" for buttons placed on always-dark surfaces (terminal, code cards). */
  tone?: "auto" | "dark";
};

export function CopyButton({ text, label = "Copy to clipboard", className = "", tone = "auto" }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard API unavailable (insecure context / old browser): fall back.
      const area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    setCopied(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1800);
  }

  const toneClass =
    tone === "dark"
      ? "text-zinc-400 hover:bg-white/10 hover:text-white"
      : "text-subtle hover:bg-surface-3 hover:text-fg";

  return (
    <button
      type="button"
      onClick={copy}
      className={`inline-flex size-8 shrink-0 items-center justify-center rounded-lg transition-colors ${toneClass} ${className}`}
      aria-label={copied ? "Copied" : label}
      title={copied ? "Copied" : label}
    >
      {copied ? <Check className="size-4 text-emerald-400" aria-hidden="true" /> : <Copy className="size-4" aria-hidden="true" />}
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied to clipboard" : ""}
      </span>
    </button>
  );
}
