import type { ReactNode } from "react";

import { CloseButton } from "@/components/base/buttons/close-button";
import { Drawer as BoardDrawer, DrawerBody, DrawerHeader } from "@/components/base/drawer/drawer";

interface DrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  header?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: "md" | "lg";
}

/** BoardUI Drawer: a floating panel on the right, nearly full screen on a phone. */
export function Drawer({ open, onClose, title, subtitle, header, children, footer, width = "lg" }: DrawerProps) {
  return (
    <BoardDrawer
      isOpen={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      size={width === "md" ? "lg" : "xl"}
      className="gap-0 rounded-[28px] py-0"
    >
      <div className="relative border-b border-line pt-4 pb-4">
        <DrawerHeader
          title={<span className="block text-title-3-semibold text-balance">{title}</span>}
          showCloseButton={false}
          className="px-5 pr-14 sm:px-6 sm:pr-14"
        >
          {subtitle ? <div className="mt-1 text-body-regular text-muted">{subtitle}</div> : null}
          {header}
        </DrawerHeader>
        <CloseButton size="sm" aria-label="Close panel" onClick={onClose} className="absolute top-5 right-4" />
      </div>
      <DrawerBody className="px-5 py-5 text-fg sm:px-6">{children}</DrawerBody>
      {footer ? <div className="border-t border-line px-4 py-3">{footer}</div> : null}
    </BoardDrawer>
  );
}
