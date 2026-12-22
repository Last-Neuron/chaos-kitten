import { Fragment } from "react";

import { cn } from "../../lib/cn";

/**
 * Renders untrusted prose with `inline code` spans and paragraph breaks.
 * Everything becomes text nodes — no HTML is ever interpreted.
 */
export function RichText({ text, className }: { text: string; className?: string }) {
  const paragraphs = text.split(/\n{2,}/).filter((p) => p.trim());
  return (
    <div className={cn("space-y-2.5 text-body-regular leading-relaxed text-fg/90", className)}>
      {paragraphs.map((p, i) => (
        <p key={i} className="break-words">
          {p.split(/(`[^`\n]+`)/g).map((part, j) =>
            part.startsWith("`") && part.endsWith("`") && part.length > 2 ? (
              <code key={j} className="rounded-md bg-surface-3 px-1 py-px font-mono text-[0.86em] text-fg">
                {part.slice(1, -1)}
              </code>
            ) : (
              <Fragment key={j}>{part}</Fragment>
            ),
          )}
        </p>
      ))}
    </div>
  );
}
