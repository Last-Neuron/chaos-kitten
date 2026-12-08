import { TextWrap } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

import { cn } from "../../lib/cn";
import { splitHighlights } from "../../lib/highlight";
import { CopyButton } from "./CopyButton";

/**
 * Monospace viewer for untrusted text (HTTP messages, payloads, PoCs).
 * Content is rendered as text nodes only — never as HTML.
 */
export function CodeBlock({
  code,
  label,
  highlight = [],
  wrap: wrapDefault = true,
  maxHeight = "28rem",
  actions,
  className,
  copyLabel = "Copy",
}: {
  code: string;
  label?: ReactNode;
  highlight?: readonly string[];
  wrap?: boolean;
  maxHeight?: string;
  actions?: ReactNode;
  className?: string;
  copyLabel?: string;
}) {
  const [wrap, setWrap] = useState(wrapDefault);
  const segments = useMemo(() => splitHighlights(code, highlight), [code, highlight]);
  const matches = segments.filter((s) => s.match).length;
  return (
    <div className={cn("overflow-hidden rounded-xl border border-line bg-code", className)}>
      <div className="flex items-center gap-2 border-b border-line bg-surface-2/60 px-3 py-1.5">
        <div className="min-w-0 flex-1 truncate text-xs font-medium text-muted">{label}</div>
        {matches > 0 ? (
          <span className="rounded-full bg-sev-medium/15 px-2 py-px text-[11px] font-medium text-fg ring-1 ring-sev-medium/40 ring-inset">
            {matches} match{matches === 1 ? "" : "es"}
          </span>
        ) : null}
        {actions}
        <button
          type="button"
          aria-pressed={wrap}
          onClick={() => {
            setWrap((w) => !w);
          }}
          className={cn(
            "inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors hover:bg-surface-3 hover:text-fg",
            wrap ? "text-brand-strong" : "text-muted",
          )}
          title="Toggle line wrapping"
        >
          <TextWrap className="size-3.5" aria-hidden />
          <span className="hidden sm:inline">Wrap</span>
        </button>
        <CopyButton text={code} label={copyLabel} showLabel />
      </div>
      <pre
        className={cn(
          "overflow-auto px-3.5 py-3 font-mono text-[12.5px] leading-relaxed text-fg/90",
          wrap ? "break-words whitespace-pre-wrap" : "whitespace-pre",
        )}
        style={{ maxHeight }}
        tabIndex={0}
      >
        <code>
          {segments.map((s, i) =>
            s.match ? (
              <mark key={i} className="rounded-sm bg-sev-medium/30 px-0.5 text-fg ring-1 ring-sev-medium/60">
                {s.text}
              </mark>
            ) : (
              <span key={i}>{s.text}</span>
            ),
          )}
        </code>
      </pre>
    </div>
  );
}
