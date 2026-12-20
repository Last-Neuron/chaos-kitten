import { ChevronsDown, TextWrap } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";

import { cn } from "../../lib/cn";
import { countMatches, LARGE_TEXT_CHARS, MAX_HIGHLIGHTS, previewText, splitHighlights } from "../../lib/highlight";
import { CopyButton } from "./CopyButton";

/**
 * Monospace viewer for untrusted text (HTTP messages, payloads, PoCs).
 * Content is rendered as text nodes only — never as HTML. At most
 * `MAX_HIGHLIGHTS` matches are marked, and a text longer than `collapseAbove`
 * characters shows a preview (head + first match) behind a "Show full body"
 * action, so a hostile multi-megabyte response cannot freeze the page.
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
  collapseAbove = LARGE_TEXT_CHARS,
}: {
  code: string;
  label?: ReactNode;
  highlight?: readonly string[];
  wrap?: boolean;
  maxHeight?: string;
  actions?: ReactNode;
  className?: string;
  copyLabel?: string;
  collapseAbove?: number;
}) {
  const [wrap, setWrap] = useState(wrapDefault);
  const [expanded, setExpanded] = useState(false);
  const preview = useMemo(
    () => (expanded ? { text: code, omitted: 0 } : previewText(code, highlight, collapseAbove)),
    [code, highlight, collapseAbove, expanded],
  );
  const segments = useMemo(() => splitHighlights(preview.text, highlight), [preview.text, highlight]);
  const matches = useMemo(() => countMatches(code, highlight, MAX_HIGHLIGHTS + 1), [code, highlight]);
  return (
    <div className={cn("overflow-hidden rounded-xl border border-line bg-code", className)}>
      <div className="flex items-center gap-2 border-b border-line bg-surface-2/60 px-3 py-1.5">
        <div className="min-w-0 flex-1 truncate text-xs font-medium text-muted">{label}</div>
        {matches > 0 ? (
          <span className="rounded-full bg-sev-medium/15 px-2 py-px text-[11px] font-medium text-fg ring-1 ring-sev-medium/40 ring-inset">
            {matches > MAX_HIGHLIGHTS ? `${MAX_HIGHLIGHTS}+ matches` : `${matches} match${matches === 1 ? "" : "es"}`}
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
      {preview.omitted > 0 ? (
        <div className="flex flex-wrap items-center gap-2 border-t border-line bg-surface-2/60 px-3 py-1.5 text-xs text-muted">
          <span>
            Showing a preview: {preview.omitted.toLocaleString("en-US")} of {code.length.toLocaleString("en-US")} characters hidden.
          </span>
          <button
            type="button"
            onClick={() => {
              setExpanded(true);
            }}
            className="inline-flex items-center gap-1 rounded-md px-2 py-1 font-medium text-brand-strong hover:bg-surface-3"
          >
            <ChevronsDown className="size-3.5" aria-hidden />
            Show full body
          </button>
        </div>
      ) : null}
    </div>
  );
}
