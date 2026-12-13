import { useId, type ReactNode } from "react";

import { cn } from "../../lib/cn";

export interface RadioCardOption<T extends string> {
  value: T;
  label: string;
  description: ReactNode;
  icon?: ReactNode;
}

/** A radio group rendered as selectable cards (native radios: arrow keys work). */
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
  const name = useId();
  return (
    <fieldset className={className}>
      <legend className="sr-only">{label}</legend>
      <div className="grid gap-3 sm:grid-cols-3">
        {options.map((o) => {
          const checked = o.value === value;
          return (
            <label
              key={o.value}
              className={cn(
                "relative flex cursor-pointer flex-col rounded-xl border p-3.5 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-ring",
                checked ? "border-brand bg-brand/10 ring-1 ring-brand/40" : "border-line-strong hover:border-subtle",
              )}
            >
              <input
                type="radio"
                name={name}
                value={o.value}
                checked={checked}
                onChange={() => {
                  onChange(o.value);
                }}
                className="sr-only"
              />
              <span className="flex items-center gap-2 text-sm font-semibold">
                {o.icon}
                {o.label}
                <span
                  aria-hidden
                  className={cn("ml-auto grid size-4 place-items-center rounded-full border", checked ? "border-brand" : "border-line-strong")}
                >
                  {checked ? <span className="size-2 rounded-full bg-brand" /> : null}
                </span>
              </span>
              <span className="mt-1 text-[12.5px] text-muted">{o.description}</span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}
