import type { ReactNode } from "react";

import { Checkbox as BoardCheckbox } from "@/components/base/checkbox/checkbox";

import { cn } from "../../lib/cn";

/** BoardUI checkbox with a free-form label; supports `indeterminate`. */
export function Checkbox({
  checked,
  indeterminate = false,
  onChange,
  label,
  className,
  disabled = false,
  labelClassName,
}: {
  checked: boolean;
  indeterminate?: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  className?: string;
  disabled?: boolean;
  labelClassName?: string;
}) {
  return (
    <BoardCheckbox
      isSelected={checked}
      isIndeterminate={indeterminate}
      isDisabled={disabled}
      onChange={onChange}
      className={cn(
        "items-start gap-2.5 [&>span:first-of-type]:mt-0.5 [&>span:last-of-type]:min-w-0 [&>span:last-of-type]:flex-1",
        className,
      )}
    >
      <span className={cn("block text-body-regular", labelClassName)}>{label}</span>
    </BoardCheckbox>
  );
}
