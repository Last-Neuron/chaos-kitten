import { Trash2 } from "lucide-react";

import { errorMessage } from "../../api/errors";
import { useDeleteScan } from "../../api/queries";
import type { ScanSummary } from "../../api/types";
import { isTerminalStatus } from "../../api/types";
import { scanTitle } from "../../lib/scans";
import { Button } from "../ui/Button";
import { Dialog } from "../ui/Dialog";
import { useToast } from "../ui/toastContext";

export function DeleteScanDialog({
  scan,
  onClose,
  onDeleted,
}: {
  scan: Pick<ScanSummary, "id" | "name" | "api_title" | "target" | "status"> | null;
  onClose: () => void;
  onDeleted?: () => void;
}) {
  const del = useDeleteScan();
  const { toast } = useToast();
  const running = scan ? !isTerminalStatus(scan.status) : false;
  return (
    <Dialog
      open={scan !== null}
      onClose={onClose}
      role="alertdialog"
      size="sm"
      icon={
        <div className="grid size-9 place-items-center rounded-xl bg-danger/12 text-danger">
          <Trash2 className="size-5" aria-hidden />
        </div>
      }
      title="Delete this scan?"
      description={
        scan ? (
          <>
            <span className="font-medium text-fg">{scanTitle(scan)}</span> and its findings, events, audit log and reports will be
            removed from the data directory.{running ? " The scan is still running — it will be cancelled first." : ""} This cannot be
            undone.
          </>
        ) : null
      }
      footer={
        <>
          <Button variant="ghost" onClick={onClose} data-autofocus>
            Keep it
          </Button>
          <Button
            variant="danger"
            loading={del.isPending}
            onClick={() => {
              if (!scan) return;
              del.mutate(scan.id, {
                onSuccess: () => {
                  toast({ tone: "success", title: "Scan deleted", description: scanTitle(scan) });
                  onClose();
                  onDeleted?.();
                },
                onError: (error) => {
                  toast({ tone: "error", title: "Could not delete the scan", description: errorMessage(error) });
                },
              });
            }}
          >
            Delete scan
          </Button>
        </>
      }
    />
  );
}
