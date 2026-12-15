import { Download, ExternalLink, FileBadge, FileCode2, FileJson, FileText, FileType, ScrollText, type LucideIcon } from "lucide-react";
import { useState } from "react";

import { useApi } from "../../api/apiContext";
import { errorMessage } from "../../api/errors";
import { useServerInfo } from "../../api/queries";
import { tokenStore } from "../../api/token";
import type { ReportFormat } from "../../api/types";
import { saveBlob } from "../../lib/download";
import { IS_MOCK } from "../../lib/env";
import { openHtmlReport, REPORT_FORMATS } from "../../lib/reports";
import { Button } from "../ui/Button";
import { CodeBlock } from "../ui/CodeBlock";
import { useToast } from "../ui/toastContext";
import { Tooltip } from "../ui/Tooltip";

const ICONS: Record<ReportFormat, LucideIcon> = {
  html: FileCode2,
  json: FileJson,
  markdown: FileText,
  sarif: FileBadge,
  junit: ScrollText,
  pdf: FileType,
};

export function ReportsPanel({ scanId, running }: { scanId: string; running: boolean }) {
  const api = useApi();
  const info = useServerInfo();
  const { toast } = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const pdfAvailable = info.data?.extras.pdf ?? false;

  const download = async (format: ReportFormat) => {
    setBusy(format);
    try {
      const file = await api.downloadReport(scanId, format);
      saveBlob(file.blob, file.filename);
      toast({ tone: "success", title: "Report downloaded", description: file.filename });
    } catch (error) {
      toast({ tone: "error", title: "Could not build the report", description: errorMessage(error) });
    } finally {
      setBusy(null);
    }
  };

  const openHtml = () => {
    openHtmlReport(api, scanId, { direct: !IS_MOCK && tokenStore.get() === null }).catch((error: unknown) => {
      toast({ tone: "error", title: "Could not open the report", description: errorMessage(error) });
    });
  };

  return (
    <div className="space-y-5 p-5">
      {running ? (
        <p className="rounded-xl border border-brand/30 bg-brand/8 px-4 py-3 text-[13px] text-muted">
          The scan is still running — reports contain the findings so far. Download again when it finishes for the full picture.
        </p>
      ) : null}
      <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {REPORT_FORMATS.map((meta) => {
          const Icon = ICONS[meta.format];
          const disabled = meta.format === "pdf" && !pdfAvailable;
          const downloadButton = (
            <Button
              size="sm"
              variant={meta.format === "html" ? "outline" : "secondary"}
              loading={busy === meta.format}
              disabled={disabled}
              icon={<Download className="size-4" aria-hidden />}
              onClick={() => {
                void download(meta.format);
              }}
              aria-label={`Download ${meta.label}`}
            >
              Download
            </Button>
          );
          return (
            <li key={meta.format} className="flex flex-col rounded-xl border border-line bg-surface-2/40 p-4">
              <div className="flex items-start gap-3">
                <div className="grid size-10 shrink-0 place-items-center rounded-xl bg-brand/12 text-brand-strong ring-1 ring-brand/25">
                  <Icon className="size-5" aria-hidden />
                </div>
                <div className="min-w-0">
                  <h3 className="text-sm font-semibold">
                    {meta.label} <span className="font-mono text-xs font-normal text-subtle">{meta.ext}</span>
                  </h3>
                  <p className="mt-0.5 text-[13px] text-muted">{meta.description}</p>
                </div>
              </div>
              <div className="mt-4 flex flex-wrap gap-2 pt-1">
                {meta.format === "html" ? (
                  <Button size="sm" variant="primary" icon={<ExternalLink className="size-4" aria-hidden />} onClick={openHtml}>
                    Open HTML report
                  </Button>
                ) : null}
                {disabled ? (
                  <Tooltip content="PDF export needs the optional extra: pip install 'chaos-kitten[pdf]'">
                    {(props) => <span {...props} tabIndex={0} className="rounded-lg">{downloadButton}</span>}
                  </Tooltip>
                ) : (
                  downloadButton
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <div>
        <p className="mb-2 text-[13px] text-muted">Re-render any format later from the terminal:</p>
        <CodeBlock code={`chaos-kitten report ${scanId} -f sarif -f html -o ./chaos-kitten-reports`} label="Terminal" maxHeight="6rem" />
      </div>
    </div>
  );
}
