import { useId, type ReactElement, type ReactNode } from "react";

import { cn } from "../../lib/cn";

/**
 * Hint shown on hover and keyboard focus, in BoardUI's tooltip style. It is
 * CSS-only, so it also works around disabled controls; the trigger gets
 * `aria-describedby` so screen readers announce the text too.
 */
export function Tooltip({
  content,
  children,
  className,
  block = false,
}: {
  content: ReactNode;
  children: (props: { "aria-describedby": string }) => ReactElement;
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
          "pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 w-max max-w-60 -translate-x-1/2 rounded-lg border border-border-button-default bg-background-primary-default px-2.5 py-1.5 text-caption-1-medium text-fg opacity-0 shadow-dropdown transition-opacity duration-150",
          "group-focus-within/tt:opacity-100 group-hover/tt:opacity-100",
          className,
        )}
      >
        {content}
      </span>
    </span>
  );
}
