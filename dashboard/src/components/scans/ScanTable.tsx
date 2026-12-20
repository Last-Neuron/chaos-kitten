import { Trash2 } from "lucide-react";
import { Link } from "react-router";

import type { ScanSummary } from "../../api/types";
import { isTerminalStatus } from "../../api/types";
import { useNow } from "../../hooks/useNow";
import { cn } from "../../lib/cn";
import { formatDateTime, formatDuration, formatNumber, formatRelative, hostOf } from "../../lib/format";
import { scanDuration, scanTitle } from "../../lib/scans";
import { SEVERITY_META, SEVERITY_ORDER, totalFindings } from "../../lib/severity";
import { SeverityBar } from "../ui/SeverityBar";
import { StatusChip } from "../ui/StatusChip";

function FindingsCell({ scan }: { scan: ScanSummary }) {
  const total = totalFindings(scan.stats.by_severity);
  if (scan.status === "failed") return <span className="text-subtle">—</span>;
  if (total === 0) {
    return <span className="text-[13px] text-subtle">{isTerminalStatus(scan.status) ? "None 🐾" : "None yet"}</span>;
  }
  const top = SEVERITY_ORDER.filter((s) => s === "critical" || s === "high").filter((s) => scan.stats.by_severity[s] > 0);
  return (
    <div className="min-w-[8.5rem]">
      <div className="flex items-baseline gap-2 text-[13px] whitespace-nowrap">
        <span className="font-semibold text-fg tabular-nums">{formatNumber(total)}</span>
        {top.map((s) => (
          <span key={s} className="inline-flex items-center gap-1 text-xs text-muted tabular-nums">
            <span aria-hidden className={cn("size-1.5 rounded-full", SEVERITY_META[s].dot)} />
            {scan.stats.by_severity[s]} {SEVERITY_META[s].label.toLowerCase()}
          </span>
        ))}
      </div>
      <SeverityBar counts={scan.stats.by_severity} className="mt-1.5 max-w-44" height="h-1.5" />
    </div>
  );
}

/** Scans as a table; the whole row links to the scan. */
export function ScanTable({
  scans,
  onDelete,
  compact = false,
  caption,
}: {
  scans: readonly ScanSummary[];
  onDelete?: (scan: ScanSummary) => void;
  compact?: boolean;
  caption: string;
}) {
  const now = useNow(scans.some((s) => !isTerminalStatus(s.status)));
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="border-b border-line text-xs font-medium text-subtle">
            <th scope="col" className="py-2.5 pr-3 pl-5 font-medium">
              Status
            </th>
            <th scope="col" className="px-3 py-2.5 font-medium">
              Scan
            </th>
            <th scope="col" className="px-3 py-2.5 font-medium">
              Findings
            </th>
            {!compact ? (
              <th scope="col" className="hidden px-3 py-2.5 text-right font-medium md:table-cell">
                Endpoints
              </th>
            ) : null}
            <th scope="col" className="hidden px-3 py-2.5 text-right font-medium sm:table-cell">
              Duration
            </th>
            {!compact ? (
              <th scope="col" className={cn("hidden px-3 py-2.5 font-medium lg:table-cell", !onDelete && "pr-5")}>
                Started
              </th>
            ) : null}
            {onDelete ? (
              <th scope="col" className="py-2.5 pr-4 pl-2">
                <span className="sr-only">Actions</span>
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {scans.map((scan) => {
            const title = scanTitle(scan);
            return (
              <tr key={scan.id} className="group relative transition-colors hover:bg-surface-2/60">
                <td className="py-3 pr-3 pl-5 align-top">
                  <StatusChip status={scan.status} />
                </td>
                <td className="max-w-[22rem] px-3 py-3 align-top">
                  <Link
                    to={`/scans/${encodeURIComponent(scan.id)}`}
                    className="block truncate font-medium text-fg after:absolute after:inset-0 after:content-[''] focus-visible:outline-none group-focus-within:underline"
                  >
                    {title}
                  </Link>
                  <div className="mt-0.5 truncate font-mono text-xs text-subtle">
                    {hostOf(scan.target)}
                    {compact ? (
                      <span className="font-sans">
                        {" · "}
                        <time dateTime={scan.started_at} title={formatDateTime(scan.started_at)}>
                          {formatRelative(scan.started_at, now)}
                        </time>
                      </span>
                    ) : scan.api_title && scan.api_title !== title ? (
                      <span className="font-sans"> · {scan.api_title}</span>
                    ) : null}
                  </div>
                </td>
                <td className="px-3 py-3 align-top">
                  <FindingsCell scan={scan} />
                </td>
                {!compact ? (
                  <td className="hidden px-3 py-3 text-right align-top text-muted tabular-nums md:table-cell">
                    {scan.stats.endpoints ? formatNumber(scan.stats.endpoints) : "—"}
                  </td>
                ) : null}
                <td className="hidden px-3 py-3 text-right align-top whitespace-nowrap text-muted tabular-nums sm:table-cell">
                  {scan.status === "pending" ? "—" : formatDuration(scanDuration(scan, now))}
                </td>
                {!compact ? (
                  <td className={cn("hidden px-3 py-3 align-top whitespace-nowrap text-muted lg:table-cell", !onDelete && "pr-5")}>
                    <time dateTime={scan.started_at} title={formatDateTime(scan.started_at)}>
                      {formatRelative(scan.started_at, now)}
                    </time>
                  </td>
                ) : null}
                {onDelete ? (
                  <td className="py-2.5 pr-4 pl-2 text-right align-top">
                    <button
                      type="button"
                      onClick={() => {
                        onDelete(scan);
                      }}
                      className="relative z-10 rounded-lg p-1.5 text-subtle opacity-70 transition hover:bg-danger/10 hover:text-danger hover:opacity-100 focus-visible:opacity-100"
                      aria-label={`Delete scan ${title}`}
                      title="Delete scan"
                    >
                      <Trash2 className="size-4" aria-hidden />
                    </button>
                  </td>
                ) : null}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
