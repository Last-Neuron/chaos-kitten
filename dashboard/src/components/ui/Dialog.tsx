import type { ReactNode } from "react";

import { CloseButton } from "@/components/base/buttons/close-button";
import { Modal, ModalBody, ModalFooter, ModalHeader } from "@/components/base/modal/modal";

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  icon?: ReactNode;
  size?: "sm" | "md" | "lg";
  role?: "dialog" | "alertdialog";
}

/** BoardUI Modal, controlled: focus is trapped, returns on close, and Escape closes it. */
export function Dialog({ open, onClose, title, description, children, footer, icon, size = "md", role = "dialog" }: DialogProps) {
  return (
    <Modal
      isOpen={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      // A confirmation asks for an answer: a press outside does not dismiss it.
      isDismissable={role === "dialog"}
      role={role}
      size={size}
      className="rounded-[28px]"
    >
      {icon ? <div className="px-4 pb-1">{icon}</div> : null}
      <ModalHeader title={title} description={description} showCloseButton={false} className="pr-12" />
      <CloseButton size="sm" aria-label="Close dialog" onClick={onClose} className="absolute top-4 right-4" />
      {children ? <ModalBody>{children}</ModalBody> : null}
      {footer ? <ModalFooter>{footer}</ModalFooter> : null}
    </Modal>
  );
}
