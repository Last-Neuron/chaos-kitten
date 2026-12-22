import { cx } from "@/utils/cx";

/** Join class names, skipping falsy values; later Tailwind utilities win over earlier ones. */
export function cn(...parts: (string | false | null | undefined)[]): string {
  return cx(...parts);
}
