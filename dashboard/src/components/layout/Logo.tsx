import { cn } from "../../lib/cn";
import { publicAsset } from "../../lib/env";

/**
 * The kitten's head. The small drawing drops the whiskers so it stays clear at
 * icon sizes. The sources are in `docs/assets/brand/`.
 */
export function LogoMark({ className, size = 32 }: { className?: string; size?: number }) {
  return (
    <img
      src={publicAsset(size > 40 ? "mark.svg" : "mark-small.svg")}
      alt=""
      width={size}
      height={size}
      className={cn("shrink-0", className)}
    />
  );
}

export function Wordmark({ className, size = "md" }: { className?: string; size?: "md" | "lg" }) {
  return <span className={cn("leading-none font-bold tracking-[-0.02em]", size === "lg" ? "text-[20px]" : "text-[17px]", className)}>Chaos Kitten</span>;
}

/** The kitten for empty and lost states: waiting for something to push, or caught pushing a vase. */
export function KittenScene({ scene, className }: { scene: "waiting" | "tipped"; className?: string }) {
  return (
    <img
      src={publicAsset(scene === "tipped" ? "kitten.svg" : "kitten-waiting.svg")}
      alt=""
      width={180}
      height={163}
      className={cn("max-w-full", className)}
    />
  );
}
