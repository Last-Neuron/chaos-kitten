import type { ScanSummary, Severity } from "../api/types";
import { isTerminalStatus } from "../api/types";
import { elapsedSeconds, hostOf } from "./format";
import { SEVERITY_ORDER } from "./severity";

/** Seconds a scan took (or has been running). */
export function scanDuration(scan: Pick<ScanSummary, "status" | "started_at" | "finished_at" | "stats">, now = Date.now()): number {
  if (isTerminalStatus(scan.status) && scan.stats.duration_s > 0) return scan.stats.duration_s;
  return elapsedSeconds(scan.started_at, scan.finished_at, now);
}

export function scanTitle(scan: Pick<ScanSummary, "name" | "api_title" | "target">): string {
  return scan.name ?? scan.api_title ?? hostOf(scan.target);
}

/** Most recent finished scan per target (what is still "open" there). */
export function latestPerTarget(scans: readonly ScanSummary[]): ScanSummary[] {
  const byTarget = new Map<string, ScanSummary>();
  const sorted = [...scans].sort((a, b) => b.started_at.localeCompare(a.started_at));
  for (const scan of sorted) {
    if (scan.status === "failed" || scan.status === "pending" || scan.status === "running") continue;
    if (!byTarget.has(scan.target)) byTarget.set(scan.target, scan);
  }
  return [...byTarget.values()];
}

export function sumBySeverity(scans: readonly ScanSummary[]): Record<Severity, number> {
  const out: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const scan of scans) {
    for (const s of SEVERITY_ORDER) out[s] += scan.stats.by_severity[s];
  }
  return out;
}
