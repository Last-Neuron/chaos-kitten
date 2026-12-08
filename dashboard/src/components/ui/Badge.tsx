import type { ComponentProps } from "react";

import { cn } from "../../lib/cn";
import { TONES, type Tone } from "./styles";

type BadgeProps = ComponentProps<"span"> & { tone?: Tone; size?: "sm" | "md"; mono?: boolean };

export function Badge({ tone = "neutral", size = "sm", mono = false, className, ...rest }: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md font-medium whitespace-nowrap ring-1 ring-inset",
        size === "sm" ? "px-1.5 py-0.5 text-[11.5px]" : "px-2 py-1 text-xs",
        mono && "font-mono",
        TONES[tone],
        className,
      )}
      {...rest}
    />
  );
}
