import { useId, type ReactElement, type ReactNode } from "react";

import { cn } from "../../lib/cn";

/**
 * CSS-only tooltip shown on hover and keyboard focus. The trigger gets
 * `aria-describedby` so screen readers announce the text too.
 */
export function Tooltip({
  content,
  children,
  side = "top",
  className,
  block = false,
}: {
  content: ReactNode;
  children: (props: { "aria-describedby": string }) => ReactElement;
  side?: "top" | "bottom";
  className?: string;
  block?: boolean;
}) {
  const id = useId();
  return (
    <span className={cn("group/tt relative", block ? "flex" : "inline-flex")}>
      {children({ "aria-describedby": id })}
      <span
        id={id}
        role="tooltip"
        className={cn(
          "pointer-events-none absolute left-1/2 z-50 w-max max-w-72 -translate-x-1/2 rounded-lg border border-line-strong bg-surface-3 px-2.5 py-1.5 text-xs leading-snug font-normal text-fg opacity-0 shadow-card transition-opacity duration-150",
          "group-focus-within/tt:opacity-100 group-hover/tt:opacity-100",
          side === "top" ? "bottom-full mb-2" : "top-full mt-2",
          className,
        )}
      >
        {content}
      </span>
    </span>
  );
}
