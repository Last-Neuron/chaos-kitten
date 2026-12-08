import { X } from "lucide-react";
import { useId, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";

import { cn } from "../../lib/cn";
import { useModal } from "./focus";

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  header?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: "md" | "lg" | "xl";
  label?: string;
}

/** Right-hand side panel (full-screen on mobile). */
export function Drawer({ open, onClose, title, subtitle, header, children, footer, width = "lg", label }: DrawerProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useModal(ref, open, onClose);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 animate-fade-in bg-black/50 backdrop-blur-[1px]" onClick={onClose} aria-hidden />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={label ? undefined : titleId}
        aria-label={label}
        tabIndex={-1}
        className={cn(
          "absolute inset-y-0 right-0 flex w-full animate-slide-in-right flex-col border-l border-line bg-surface shadow-2xl outline-none",
          width === "md" && "sm:max-w-xl",
          width === "lg" && "sm:max-w-3xl",
          width === "xl" && "sm:max-w-5xl",
        )}
      >
        <div className="glow border-b border-line px-5 pt-4 pb-4 sm:px-6">
          <div className="flex items-start gap-3">
            <div className="min-w-0 flex-1">
              <h2 id={titleId} className="text-lg leading-snug font-semibold tracking-tight text-balance">
                {title}
              </h2>
              {subtitle ? <div className="mt-1 text-sm text-muted">{subtitle}</div> : null}
            </div>
            <button
              type="button"
              onClick={onClose}
              className="-mr-1 rounded-lg p-1.5 text-subtle hover:bg-surface-2 hover:text-fg"
              aria-label="Close panel"
            >
              <X className="size-5" aria-hidden />
            </button>
          </div>
          {header}
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-5 sm:px-6">{children}</div>
        {footer ? <div className="border-t border-line px-5 py-3 sm:px-6">{footer}</div> : null}
      </div>
    </div>,
    document.body,
  );
}
