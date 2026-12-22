import { CircleCheck, CircleX, Info, X } from "lucide-react";
import { useCallback, useMemo, useRef, useState, type ReactNode } from "react";

import { cn } from "../../lib/cn";
import { ToastContext, type ToastApi, type ToastInput } from "./toastContext";

interface ToastItem extends ToastInput {
  id: number;
}

const ICONS = {
  success: <CircleCheck className="size-5 text-ok" aria-hidden />,
  error: <CircleX className="size-5 text-danger" aria-hidden />,
  info: <Info className="size-5 text-fg" aria-hidden />,
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => {
    setItems((list) => list.filter((t) => t.id !== id));
  }, []);

  const toast = useCallback(
    (input: ToastInput) => {
      const id = nextId.current++;
      setItems((list) => [...list.slice(-3), { ...input, id }]);
      setTimeout(
        () => {
          dismiss(id);
        },
        input.durationMs ?? (input.tone === "error" ? 7000 : 4500),
      );
    },
    [dismiss],
  );

  const api = useMemo<ToastApi>(() => ({ toast }), [toast]);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div className="pointer-events-none fixed inset-x-0 bottom-0 z-[60] flex flex-col items-center gap-2 p-4 sm:items-end">
        <div aria-live="polite" className="contents">
          {items
            .filter((t) => t.tone !== "error")
            .map((t) => (
              <ToastCard key={t.id} item={t} onDismiss={dismiss} />
            ))}
        </div>
        <div aria-live="assertive" className="contents">
          {items
            .filter((t) => t.tone === "error")
            .map((t) => (
              <ToastCard key={t.id} item={t} onDismiss={dismiss} />
            ))}
        </div>
      </div>
    </ToastContext.Provider>
  );
}

function ToastCard({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  return (
    <div
      role={item.tone === "error" ? "alert" : "status"}
      className={cn(
        "pointer-events-auto flex w-full max-w-sm animate-pop-in items-start gap-3 rounded-2xl border border-border-button-default bg-background-primary-default px-4 py-3 shadow-lg",
        item.tone === "error" && "border-danger/40",
      )}
    >
      <div className="mt-px">{ICONS[item.tone ?? "info"]}</div>
      <div className="min-w-0 flex-1">
        <p className="text-body-medium">{item.title}</p>
        {item.description ? <p className="mt-0.5 text-body-2-regular break-words text-muted">{item.description}</p> : null}
      </div>
      <button
        type="button"
        className="-mr-1 rounded-md p-1 text-subtle hover:bg-surface-2 hover:text-fg"
        onClick={() => {
          onDismiss(item.id);
        }}
        aria-label="Dismiss notification"
      >
        <X className="size-4" aria-hidden />
      </button>
    </div>
  );
}
