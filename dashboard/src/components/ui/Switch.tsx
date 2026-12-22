import { useId, type ReactNode } from "react";

import { Switch as BoardSwitch } from "@/components/base/switch/switch";

import { cn } from "../../lib/cn";

export function Switch({
  checked,
  onChange,
  label,
  description,
  disabled = false,
  tone = "brand",
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
  tone?: "brand" | "danger";
}) {
  const id = useId();
  const labelId = `${id}-label`;
  const descId = `${id}-desc`;
  return (
    <div className={cn("relative flex items-start gap-3", disabled && "opacity-60")}>
      <BoardSwitch
        size="sm"
        isSelected={checked}
        isDisabled={disabled}
        onChange={onChange}
        aria-labelledby={labelId}
        aria-describedby={description ? descId : undefined}
        // The whole row toggles; the accent turns red for a dangerous setting.
        className={cn(
          "mt-0.5 after:absolute after:inset-0 after:content-['']",
          tone === "danger" &&
            "[--color-accent-500:var(--color-red-500)] [--color-accent-600:var(--color-red-600)] [--color-accent-contrast:white]",
        )}
      />
      <div className="min-w-0">
        <span id={labelId} className="text-body-medium text-fg">
          {label}
        </span>
        {description ? (
          <div id={descId} className="mt-0.5 text-body-2-regular text-muted">
            {description}
          </div>
        ) : null}
      </div>
    </div>
  );
}
