import { ArrowRight, Radio } from "lucide-react";
import { Link } from "react-router";

import { SpinnerGlyph } from "@/components/base/spinner/spinner";

import type { ScanSummary } from "../../api/types";
import { useNow } from "../../hooks/useNow";
import { useScanLive } from "../../hooks/useScanLive";
import { formatDuration, formatNumber, maskUrlCredentials } from "../../lib/format";
import { currentPhaseState, overallProgress, PHASE_HINTS, phaseLabel } from "../../lib/progress";
import { scanDuration, scanTitle } from "../../lib/scans";
import { totalFindings } from "../../lib/severity";
import { buttonClasses } from "../ui/styles";
import { ProgressBar } from "../ui/ProgressBar";
import { SeverityBar } from "../ui/SeverityBar";

/** Compact live view of a running scan (Overview). */
export function LiveScanCard({ scan }: { scan: ScanSummary }) {
  const live = useScanLive(scan.id, true);
  const now = useNow(true);
  const progress = overallProgress(live);
  const phase = currentPhaseState(live);
  const counts = live.findings.length > 0 ? countLive(live.findings) : scan.stats.by_severity;
  const found = totalFindings(counts);
  return (
    <div className="card p-5">
      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:items-center">
        <div className="min-w-0">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-caption-1-regular font-medium text-fg">
                <SpinnerGlyph size="sm" />
                Scan in progress
              </div>
              <h2 className="mt-1.5 truncate text-title-3-regular font-semibold">{scanTitle(scan)}</h2>
              <p className="truncate font-mono text-caption-1-regular text-subtle">{maskUrlCredentials(scan.target)}</p>
            </div>
            <Link to={`/scans/${encodeURIComponent(scan.id)}`} className={buttonClasses("outline", "sm", "shrink-0")}>
              <Radio className="size-4" aria-hidden />
              Watch live
              <ArrowRight className="size-4" aria-hidden />
            </Link>
          </div>
          <div className="mt-4">
            <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2 text-body-2-regular">
              <span className="font-medium text-fg">
                {phase ? phaseLabel(phase.name) : live.started ? "Starting…" : "Connecting…"}
                {phase ? <span className="font-normal text-muted"> — {PHASE_HINTS[phase.name] ?? ""}</span> : null}
              </span>
              <span className="text-muted tabular-nums">{Math.round(progress * 100)}%</span>
            </div>
            <ProgressBar value={live.started ? progress : null} label={`Progress of ${scanTitle(scan)}`} />
          </div>
        </div>
        <div className="rounded-2xl bg-surface p-4 shadow-card">
          <dl className="grid grid-cols-3 gap-3 text-body-2-regular">
            <div>
              <dt className="text-subtle">Elapsed</dt>
              <dd className="mt-0.5 text-title-3-regular font-semibold tabular-nums">{formatDuration(scanDuration(scan, now))}</dd>
            </div>
            <div>
              <dt className="text-subtle">Requests</dt>
              <dd className="mt-0.5 text-title-3-regular font-semibold tabular-nums">
                {formatNumber(live.requests ?? scan.stats.requests_sent)}
              </dd>
            </div>
            <div>
              <dt className="text-subtle">Findings</dt>
              <dd className="mt-0.5 text-title-3-regular font-semibold tabular-nums">{formatNumber(found)}</dd>
            </div>
          </dl>
          <SeverityBar counts={counts} className="mt-3" height="h-1.5" emptyLabel="No findings yet" />
        </div>
      </div>
    </div>
  );
}

function countLive(findings: { severity: keyof ScanSummary["stats"]["by_severity"] }[]): ScanSummary["stats"]["by_severity"] {
  const out = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) out[f.severity] += 1;
  return out;
}
