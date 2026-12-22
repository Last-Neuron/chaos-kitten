import type { ComponentProps } from "react";

import { Chip, type ChipColor } from "@/components/base/badges/chip";

import { cn } from "../../lib/cn";
import type { Tone } from "./styles";

type BadgeProps = Omit<ComponentProps<"span">, "color"> & { tone?: Tone; size?: "sm" | "md"; mono?: boolean };

const COLORS: Record<Tone, ChipColor> = {
  neutral: "soft",
  brand: "neutral",
  success: "lime",
  warning: "yellow",
  danger: "rose",
  info: "neutral",
};

export function Badge({ tone = "neutral", size = "sm", mono = false, className, ...rest }: BadgeProps) {
  return (
    <Chip
      variant="caption"
      color={COLORS[tone]}
      className={cn(
        "gap-1 rounded-full px-2",
        size === "sm" ? "py-0.5" : "py-1",
        (tone === "brand" || tone === "info") && "text-fg",
        mono && "font-mono",
        className,
      )}
      {...rest}
    />
  );
}
