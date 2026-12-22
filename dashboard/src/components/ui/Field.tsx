import { useId, type ReactNode } from "react";

import { cn } from "../../lib/cn";

export interface FieldControlProps {
  id: string;
  "aria-invalid"?: true;
  "aria-describedby"?: string;
}

/** Label + control + hint + error, with ids wired for screen readers. */
export function Field({
  label,
  hint,
  error,
  required = false,
  children,
  className,
  labelAside,
}: {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | undefined;
  required?: boolean;
  children: (props: FieldControlProps) => ReactNode;
  className?: string;
  labelAside?: ReactNode;
}) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy = [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <label htmlFor={id} className="text-body-regular font-medium text-fg">
          {label}
          {required ? (
            <span className="ml-0.5 text-danger" aria-hidden>
              *
            </span>
          ) : null}
        </label>
        {labelAside}
      </div>
      {children({ id, ...(error ? { "aria-invalid": true as const } : {}), ...(describedBy ? { "aria-describedby": describedBy } : {}) })}
      {hint && !error ? (
        <p id={hintId} className="text-body-2-regular text-subtle">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="text-body-2-regular font-medium text-danger">
          {error}
        </p>
      ) : null}
    </div>
  );
}
