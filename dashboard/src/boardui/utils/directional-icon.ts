import { ArrowLeft, ArrowRight, ChevronLeft, ChevronRight } from "lucide-react";

const DIRECTIONAL = new Set<unknown>([ArrowLeft, ArrowRight, ChevronLeft, ChevronRight]);

/** Mirror arrows in right-to-left layouts; every other icon keeps its shape. */
export function directionalIconClass(icon: unknown): string | undefined {
  return DIRECTIONAL.has(icon) ? "rtl:-scale-x-100" : undefined;
}
