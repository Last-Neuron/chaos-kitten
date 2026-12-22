import type { ReactNode } from "react";

import { SegmentedControl as BoardSegmentedControl, SegmentedControlItem } from "@/components/base/segmented-control/segmented-control";

import { cn } from "../../lib/cn";

export interface SegmentOption<T extends string> {
  value: T;
  label: string;
  icon?: ReactNode;
}

/** One choice out of a few, side by side: a radio group with arrow-key focus. */
export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  label,
  size = "md",
  className,
}: {
  options: SegmentOption<T>[];
  value: T;
  onChange: (value: T) => void;
  label: string;
  size?: "sm" | "md";
  className?: string;
}) {
  return (
    <BoardSegmentedControl
      aria-label={label}
      selectedKeys={[value]}
      onSelectionChange={(keys) => {
        const next = options.find((o) => keys.has(o.value));
        if (next) onChange(next.value);
      }}
      className={cn("max-w-full overflow-x-auto rounded-full p-[3px] [scrollbar-width:none] [&>span]:rounded-full", className)}
    >
      {options.map((o) => (
        <SegmentedControlItem key={o.value} id={o.value} className={cn("gap-1.5 rounded-full px-3.5", size === "md" && "py-1.5")}>
          {o.icon}
          {o.label}
        </SegmentedControlItem>
      ))}
    </BoardSegmentedControl>
  );
}
