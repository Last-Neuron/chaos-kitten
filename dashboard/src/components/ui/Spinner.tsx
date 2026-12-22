import { Skeleton as BoardSkeleton } from "@/components/base/skeleton/skeleton";

import { cn } from "../../lib/cn";

export function Skeleton({ className }: { className?: string }) {
  return <BoardSkeleton className={cn("h-4", className)} />;
}
