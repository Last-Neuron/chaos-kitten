import { useId, type ReactNode } from "react";

import { cn } from "../../lib/cn";

export function Switch({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  tone = "brand",
  id: idProp,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  tone?: "brand" | "danger";
  id?: string;
}) {
  const autoId = useId();
  const id = idProp ?? autoId;
  const descId = `${id}-desc`;
  return (
    <div className={cn("flex items-start gap-3", disabled && "opacity-60")}>
      <button
        id={id}
        type="button"
        role="switch"
        aria-checked={checked}
        aria-describedby={description ? descId : undefined}
        disabled={disabled}
        onClick={() => {
          onChange(!checked);
        }}
        className={cn(
          "relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors duration-150 disabled:cursor-not-allowed",
          checked
            ? tone === "danger"
              ? "border-danger bg-danger"
              : "border-brand bg-brand"
            : "border-line-strong bg-surface-3",
        )}
      >
        <span
          aria-hidden
          className={cn(
            "inline-block size-3.5 rounded-full bg-white shadow transition-transform duration-150",
            checked ? "translate-x-[18px]" : "translate-x-[3px]",
          )}
        />
      </button>
      <div className="min-w-0">
        <label htmlFor={id} className="cursor-pointer text-sm font-medium text-fg">
          {label}
        </label>
        {description ? (
          <div id={descId} className="mt-0.5 text-[13px] text-muted">
            {description}
          </div>
        ) : null}
      </div>
    </div>
  );
}
