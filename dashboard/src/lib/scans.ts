import type { FailureKind, ScanResult, ScanSummary, Severity } from "../api/types";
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

/** Headline + next step for a scan that ended with errors (keyed by `ScanResult.failure`). */
const FAILURE_COPY: Record<FailureKind, { title: string; hint: string }> = {
  auth: {
    title: "Authentication failed",
    hint: "An identity could not sign in, so the kitten stopped instead of scanning anonymously. Check its token or login settings.",
  },
  spec: {
    title: "The API spec could not be loaded",
    hint: "Check the spec URL or file, or paste the spec. Without one, the target must serve it at a well-known URL such as /openapi.json.",
  },
  config: {
    title: "The scan settings are invalid",
    hint: "Check the profiles, the data directory and the optional extras the scan needs, then start a new scan.",
  },
  target_unreachable: {
    title: "The target never answered",
    hint: "Check that the API is running and reachable from the machine that runs chaos-kitten serve.",
  },
  no_endpoints: {
    title: "Nothing to test",
    hint: "The spec has no endpoints, or the endpoint filters excluded all of them.",
  },
  internal: {
    title: "Chaos Kitten hit an internal error",
    hint: "This is a bug. Please report it with the error below.",
  },
};

/** What the error banner of a scan says (`null` when the scan has no errors). */
export function scanProblem(scan: Pick<ScanResult, "status" | "errors" | "failure">): { title: string; hint: string | null } | null {
  if (scan.errors.length === 0) return null;
  if (scan.status === "failed" && scan.failure) return FAILURE_COPY[scan.failure];
  if (scan.status === "cancelled") return { title: "The scan was cancelled", hint: null };
  if (scan.status === "incomplete") return { title: "The scan ended early", hint: "The findings below are what it found until then." };
  return { title: "The scan could not finish", hint: null };
}
