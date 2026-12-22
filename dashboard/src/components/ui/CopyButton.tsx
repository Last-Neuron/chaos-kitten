import { Check, Copy } from "lucide-react";
import { useEffect, useState } from "react";

import { cn } from "../../lib/cn";
import { copyText } from "../../lib/download";

export function CopyButton({
  text,
  label = "Copy",
  className,
  showLabel = false,
}: {
  text: string;
  label?: string;
  className?: string;
  showLabel?: boolean;
}) {
  const [copied, setCopied] = useState<boolean | null>(null);
  useEffect(() => {
    if (copied === null) return;
    const t = setTimeout(() => {
      setCopied(null);
    }, 1600);
    return () => {
      clearTimeout(t);
    };
  }, [copied]);
  return (
    <button
      type="button"
      onClick={() => {
        void copyText(text).then(setCopied);
      }}
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-caption-1-regular font-medium text-muted transition-colors hover:bg-surface-3 hover:text-fg",
        className,
      )}
      aria-label={showLabel ? undefined : label}
      title={label}
    >
      {copied ? <Check className="size-3.5 text-ok" aria-hidden /> : <Copy className="size-3.5" aria-hidden />}
      {showLabel ? <span>{copied ? "Copied" : copied === false ? "Copy failed" : label}</span> : null}
      <span className="sr-only" aria-live="polite">
        {copied ? "Copied to clipboard" : copied === false ? "Copy failed" : ""}
      </span>
    </button>
  );
}
