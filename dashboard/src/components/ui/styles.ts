import { buttonStyles } from "@/components/base/buttons/button";

import { cn } from "../../lib/cn";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "outline";
export type ButtonSize = "sm" | "md" | "lg" | "icon" | "icon-sm";

const SIZES: Record<ButtonSize, string> = {
  sm: cn(buttonStyles.size.small, "gap-1.5 rounded-full px-3"),
  md: cn(buttonStyles.size.medium, "h-10 gap-1.5 rounded-full px-4"),
  lg: cn(buttonStyles.size.medium, "h-11 gap-2 rounded-full px-5"),
  icon: cn(buttonStyles.size.medium, buttonStyles.iconOnlySize.medium, "rounded-full"),
  "icon-sm": cn(buttonStyles.size.small, buttonStyles.iconOnlySize.small, "rounded-full"),
};

/** BoardUI's Button look for buttons and router links (`outline` is BoardUI's `secondary`). */
export function buttonClasses(variant: ButtonVariant = "secondary", size: ButtonSize = "md", extra?: string): string {
  return cn(buttonStyles.base, SIZES[size], buttonStyles.variant[variant === "outline" ? "secondary" : variant], extra);
}

export type Tone = "neutral" | "brand" | "success" | "warning" | "danger" | "info";
