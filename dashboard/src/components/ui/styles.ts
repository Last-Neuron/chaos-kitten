import { cn } from "../../lib/cn";

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "outline";
export type ButtonSize = "sm" | "md" | "lg" | "icon" | "icon-sm";

const VARIANTS: Record<ButtonVariant, string> = {
  primary:
    "brand-gradient text-white shadow-[0_6px_20px_-6px_rgb(168_85_247/0.6)] hover:brightness-110 active:brightness-95 disabled:brightness-100",
  secondary: "bg-surface-3 text-fg hover:bg-line-strong/70 border border-line",
  outline: "border border-line-strong text-fg hover:bg-surface-2",
  ghost: "text-muted hover:text-fg hover:bg-surface-2",
  danger: "bg-danger/90 text-white hover:bg-danger shadow-[0_6px_20px_-8px_rgb(220_38_38/0.6)]",
};

const SIZES: Record<ButtonSize, string> = {
  sm: "h-8 px-3 text-[13px] gap-1.5 rounded-lg",
  md: "h-9 px-3.5 text-sm gap-2 rounded-lg",
  lg: "h-11 px-5 text-[15px] gap-2 rounded-xl",
  icon: "size-9 rounded-lg",
  "icon-sm": "size-8 rounded-lg",
};

export function buttonClasses(variant: ButtonVariant = "secondary", size: ButtonSize = "md", extra?: string): string {
  return cn(
    "inline-flex shrink-0 items-center justify-center font-medium whitespace-nowrap transition-[background-color,color,filter,box-shadow] duration-150 select-none",
    "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
    "disabled:pointer-events-none disabled:opacity-50",
    VARIANTS[variant],
    SIZES[size],
    extra,
  );
}

export type Tone = "neutral" | "brand" | "success" | "warning" | "danger" | "info";

export const TONES: Record<Tone, string> = {
  neutral: "bg-surface-3 text-muted ring-line-strong",
  brand: "bg-brand/15 text-brand-strong ring-brand/35",
  success: "bg-ok/12 text-ok ring-ok/30",
  warning: "bg-warn/12 text-warn ring-warn/30",
  danger: "bg-danger/12 text-danger ring-danger/30",
  info: "bg-sev-low/12 text-sev-low ring-sev-low/30",
};

export function tabId(base: string, id: string): string {
  return `${base}-tab-${id}`;
}

export function panelId(base: string, id: string): string {
  return `${base}-panel-${id}`;
}
