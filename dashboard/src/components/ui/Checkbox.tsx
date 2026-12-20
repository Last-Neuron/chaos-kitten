import { Check, Minus } from "lucide-react";
import { useEffect, useRef, type ReactNode } from "react";

import { cn } from "../../lib/cn";

/** Native checkbox (keyboard + forms for free) with a custom look; supports `indeterminate`. */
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
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  const on = checked || indeterminate;
  return (
    <label className={cn("group/cb inline-flex cursor-pointer items-start gap-2.5", disabled && "cursor-not-allowed opacity-60", className)}>
      <span className="relative mt-0.5 grid size-4 shrink-0 place-items-center">
        <input
          ref={ref}
          type="checkbox"
          checked={checked}
          disabled={disabled}
          onChange={(e) => {
            onChange(e.target.checked);
          }}
          className="peer absolute inset-0 size-4 cursor-pointer appearance-none rounded-[5px] border border-line-strong bg-surface-2 transition-colors checked:border-brand checked:bg-brand indeterminate:border-brand indeterminate:bg-brand focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring disabled:cursor-not-allowed"
        />
        {on ? (
          indeterminate ? (
            <Minus className="pointer-events-none relative size-3 text-white" strokeWidth={3} aria-hidden />
          ) : (
            <Check className="pointer-events-none relative size-3 text-white" strokeWidth={3} aria-hidden />
          )
        ) : null}
      </span>
      <span className={cn("min-w-0 text-sm", labelClassName)}>{label}</span>
    </label>
  );
}
