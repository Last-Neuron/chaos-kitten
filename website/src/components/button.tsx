import type { ComponentProps, ReactNode } from "react";

import { SiteLink } from "./site-link";

type Variant = "primary" | "secondary" | "ghost";
type Size = "sm" | "md" | "lg";

const base =
  "inline-flex items-center justify-center gap-2 rounded-full font-semibold whitespace-nowrap transition-colors";
const variants: Record<Variant, string> = {
  primary: "bg-accent text-on-accent hover:bg-accent-hover",
  secondary: "border border-line-strong bg-surface text-fg hover:bg-float",
  ghost: "text-muted hover:bg-surface-2 hover:text-fg",
};
const sizes: Record<Size, string> = {
  sm: "h-10 px-4 text-[15px]",
  md: "h-11 px-5 text-base",
  lg: "h-[52px] px-7 text-[17px]",
};

export function buttonClass(variant: Variant = "primary", size: Size = "md", extra = "") {
  return `${base} ${variants[variant]} ${sizes[size]} ${extra}`.trim();
}

type ButtonLinkProps = Omit<ComponentProps<"a">, "className" | "href"> & {
  href: string;
  variant?: Variant;
  size?: Size;
  className?: string;
  children: ReactNode;
};

/** Internal navigation styled as a button. */
export function ButtonLink({ variant, size, className, children, ...props }: ButtonLinkProps) {
  return (
    <SiteLink {...props} className={buttonClass(variant, size, className)}>
      {children}
    </SiteLink>
  );
}

type ExternalButtonProps = Omit<ComponentProps<"a">, "className"> & {
  variant?: Variant;
  size?: Size;
  className?: string;
};

/** External link styled as a button. */
export function ExternalButton({ variant, size, className, children, ...props }: ExternalButtonProps) {
  return (
    <a rel="noopener noreferrer" {...props} className={buttonClass(variant, size, className)}>
      {children}
    </a>
  );
}
