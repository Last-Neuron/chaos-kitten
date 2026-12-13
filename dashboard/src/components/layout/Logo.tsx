import { cn } from "../../lib/cn";
import { publicAsset } from "../../lib/env";

export function LogoMark({ className, size = 32, glow = true }: { className?: string; size?: number; glow?: boolean }) {
  return (
    <img
      src={publicAsset(size > 96 ? "logo-256.webp" : "logo-96.webp")}
      width={size}
      height={size}
      alt=""
      aria-hidden
      decoding="async"
      className={cn("shrink-0 object-contain", glow && "drop-shadow-[0_4px_14px_rgb(168_85_247/0.45)]", className)}
    />
  );
}

export function Wordmark({ className, size = "md" }: { className?: string; size?: "md" | "lg" }) {
  return (
    <span className={cn("leading-none font-semibold tracking-tight", size === "lg" ? "text-lg" : "text-[15px]", className)}>
      Chaos <span className="brand-text">Kitten</span>
    </span>
  );
}
