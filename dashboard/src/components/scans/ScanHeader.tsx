import { CircleStop, Clock, FileCode2, Globe, Hash, Plug, TriangleAlert, CircleX } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";

import type { StreamStatus } from "../../api/sse";
import type { ScanResult } from "../../api/types";
import { isTerminalStatus } from "../../api/types";
import { useNow } from "../../hooks/useNow";
import { cn } from "../../lib/cn";
import { formatDateTime, formatDuration, formatNumber, maskUrlCredentials } from "../../lib/format";
import { coverageMcp, mcpSpecSource } from "../../lib/mcp";
import { currentPhaseState, overallProgress, PHASE_HINTS, phaseLabel, type LiveState } from "../../lib/progress";
import { scanDuration, scanProblem, scanTitle } from "../../lib/scans";
import { Button } from "../ui/Button";
import { CopyButton } from "../ui/CopyButton";
import { ProgressBar } from "../ui/ProgressBar";
import { StatusChip } from "../ui/StatusChip";
import { PhaseStepper } from "./PhaseStepper";

function MetaItem({ icon, label, children }: { icon: ReactNode; label: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 items-center gap-1.5">
      <span className="text-subtle" aria-hidden>
        {icon}
      </span>
      <span className="sr-only">{label}: </span>
      {children}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="text-xs text-subtle">{label}</dt>
      <dd className="mt-0.5 text-[15px] font-semibold tabular-nums">{value}</dd>
    </div>
  );
}

export function ScanHeader({
  scan,
  live,
  connection,
  onCancel,
  onDelete,
}: {
  scan: ScanResult;
  live: LiveState;
  connection: StreamStatus | "idle";
  onCancel: () => void;
  onDelete: () => void;
}) {
  const running = !isTerminalStatus(scan.status) && live.finished === null;
  const now = useNow(running);
  const progress = overallProgress(live);
  const phase = currentPhaseState(live);
  const requests = running ? (live.requests ?? scan.stats.requests_sent) : scan.stats.requests_sent;
  const title = scanTitle(scan);
  const problem = scanProblem(scan);
  // MCP-only scans record `mcp:/mcp,/mcp-secure` as their spec source; spec + MCP scans label coverage.
  const mcpFromSource = mcpSpecSource(scan.spec_source);
  const mcpOnly = mcpFromSource !== null;
  const mcpServers =
    mcpFromSource ?? [...new Set(scan.coverage.map((c) => coverageMcp(c)).flatMap((m) => (m ? [m.endpoint] : [])))];

  return (
    <section aria-labelledby="scan-title" className={cn("card overflow-hidden", running && "glow")}>
      <div className="p-5 sm:p-6">
        <nav aria-label="Breadcrumb" className="mb-2 text-[13px] text-subtle">
          <Link to="/scans" className="hover:text-fg hover:underline">
            Scans
          </Link>
          <span className="mx-1.5" aria-hidden>
            /
          </span>
          <span className="font-mono">{scan.id}</span>
        </nav>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-3">
              <h1 id="scan-title" className="text-2xl font-semibold tracking-tight text-balance">
                {title}
              </h1>
              <StatusChip status={running ? "running" : scan.status} />
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[13px] text-muted">
              <MetaItem icon={<Globe className="size-3.5" />} label="Target">
                <span className="truncate font-mono text-fg/90">{maskUrlCredentials(scan.target)}</span>
              </MetaItem>
              {scan.spec_source && !mcpOnly ? (
                <MetaItem icon={<FileCode2 className="size-3.5" />} label="Spec">
                  <span className="max-w-[22rem] truncate font-mono">{maskUrlCredentials(scan.spec_source)}</span>
                </MetaItem>
              ) : null}
              {mcpServers.length ? (
                <MetaItem icon={<Plug className="size-3.5" />} label="MCP servers">
                  <span className="max-w-[22rem] truncate font-mono">{maskUrlCredentials(mcpServers.join(", "))}</span>
                </MetaItem>
              ) : null}
              <MetaItem icon={<Clock className="size-3.5" />} label="Started">
                <time dateTime={scan.started_at}>{formatDateTime(scan.started_at)}</time>
              </MetaItem>
              <MetaItem icon={<Hash className="size-3.5" />} label="Scan ID">
                <span className="font-mono">{scan.id}</span>
                <CopyButton text={scan.id} label="Copy scan ID" className="-my-1 px-1" />
              </MetaItem>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {running ? (
              <Button variant="danger" icon={<CircleStop className="size-4" aria-hidden />} onClick={onCancel}>
                Cancel scan
              </Button>
            ) : null}
            <Button variant="outline" onClick={onDelete}>
              Delete
            </Button>
          </div>
        </div>

        {running ? (
          <div className="mt-6">
            <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2 text-sm">
              <span className="font-medium">
                {phase ? phaseLabel(phase.name) : live.started ? "Preparing…" : "Connecting to the event stream…"}
                {phase ? <span className="font-normal text-muted"> — {PHASE_HINTS[phase.name] ?? "working"}</span> : null}
                {phase?.total ? (
                  <span className="ml-2 font-normal text-subtle tabular-nums">
                    {formatNumber(phase.done)}/{formatNumber(phase.total)}
                  </span>
                ) : null}
              </span>
              <span className="flex items-center gap-3 text-[13px] text-muted">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    aria-hidden
                    className={cn("size-1.5 rounded-full", connection === "open" ? "bg-ok motion-safe:animate-pulse" : "bg-warn")}
                  />
                  {connection === "open" ? "Live" : connection === "error" ? "Stream lost — polling" : "Reconnecting…"}
                </span>
                <span className="font-semibold text-fg tabular-nums">{Math.round(progress * 100)}%</span>
              </span>
            </div>
            <ProgressBar value={live.started ? progress : null} label="Scan progress" />
          </div>
        ) : null}

        <div className="mt-5 space-y-4 border-t border-line pt-4">
          <PhaseStepper phases={live.phases} />
          <dl className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-3 lg:grid-cols-5">
            <Stat label="Duration" value={formatDuration(scanDuration(scan, now))} />
            <Stat label="Endpoints" value={formatNumber(scan.stats.endpoints || scan.coverage.length)} />
            <Stat label="Attack cases" value={formatNumber(scan.stats.attack_cases)} />
            <Stat label="Requests sent" value={formatNumber(requests)} />
            <Stat
              label="Blocked / failed requests"
              value={
                <span className={cn(scan.stats.requests_blocked + scan.stats.requests_failed === 0 && "text-subtle")}>
                  {formatNumber(scan.stats.requests_blocked)} / {formatNumber(scan.stats.requests_failed)}
                </span>
              }
            />
          </dl>
        </div>
      </div>

      {problem ? (
        <div role="alert" className="flex items-start gap-3 border-t border-danger/30 bg-danger/8 px-5 py-3.5 text-sm sm:px-6">
          <CircleX className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
          <div className="min-w-0">
            <p className="font-medium text-fg">{problem.title}</p>
            {problem.hint ? <p className="mt-0.5 text-[13px] text-muted">{problem.hint}</p> : null}
            <ul className="mt-1 space-y-1 font-mono text-[12.5px] break-words text-muted">
              {scan.errors.map((e) => (
                <li key={e}>{e}</li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}
      {scan.warnings.length > 0 ? (
        <div className="flex items-start gap-3 border-t border-warn/30 bg-warn/8 px-5 py-3.5 text-sm sm:px-6">
          <TriangleAlert className="mt-0.5 size-4 shrink-0 text-warn" aria-hidden />
          <ul className="space-y-1 text-[13px] text-muted">
            {scan.warnings.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
