import type { ReactNode } from "react";
import { RadioButton, RadioField } from "react-aria-components";

import { RadioDot, RadioGroup } from "@/components/base/radio/radio";

import { cn } from "../../lib/cn";

export interface RadioCardOption<T extends string> {
  value: T;
  label: string;
  description: ReactNode;
}

/** A radio group rendered as selectable cards (arrow keys move the choice). */
export function RadioCards<T extends string>({
  options,
  value,
  onChange,
  label,
  className,
}: {
  options: RadioCardOption<T>[];
  value: T;
  onChange: (value: T) => void;
  label: string;
  className?: string;
}) {
  return (
    <RadioGroup
      aria-label={label}
      value={value}
      onChange={(next) => {
        const option = options.find((o) => o.value === next);
        if (option) onChange(option.value);
      }}
      className={cn("grid gap-3 sm:grid-cols-3", className)}
    >
      {options.map((o) => (
        <RadioField key={o.value} value={o.value} className="flex">
          <RadioButton
            className={({ isSelected }) =>
              cn(
                "flex flex-1 cursor-pointer flex-col rounded-[18px] border p-4 transition-colors",
                isSelected ? "border-fg bg-surface" : "border-line-strong hover:bg-surface-2",
              )
            }
          >
            {({ isSelected, isFocusVisible }) => (
              <>
                <span className="flex items-center justify-between gap-2 text-body-semibold text-fg">
                  {o.label}
                  <RadioDot size="md" selected={isSelected} focusVisible={isFocusVisible} />
                </span>
                <span className="mt-1 text-body-2-regular text-muted">{o.description}</span>
              </>
            )}
          </RadioButton>
        </RadioField>
      ))}
    </RadioGroup>
  );
}
