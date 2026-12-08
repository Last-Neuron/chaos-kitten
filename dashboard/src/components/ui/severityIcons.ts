import { CircleDot, CircleExclamationPoint, Flame, Info, TriangleExclamationPoint, type LucideIcon } from "lucide-react";

import type { Severity } from "../../api/types";

export const SEVERITY_ICONS: Record<Severity, LucideIcon> = {
  critical: Flame,
  high: TriangleExclamationPoint,
  medium: CircleExclamationPoint,
  low: CircleDot,
  info: Info,
};
