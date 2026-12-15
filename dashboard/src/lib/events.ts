import type { ScanEvent, Severity } from "../api/types";
import { formatDuration, formatNumber } from "./format";
import { phaseLabel } from "./progress";
import { STATUS_META } from "./severity";

export type ActivityKind = "info" | "debug" | "warning" | "error" | "finding" | "phase" | "progress" | "success";

export interface ActivityItem {
  seq: number;
  ts: string;
  kind: ActivityKind;
  message: string;
  detail?: string;
  severity?: Severity;
  findingId?: string;
}

/** Human-readable line for the Activity log. */
export function describeEvent(event: ScanEvent): ActivityItem {
  const base = { seq: event.seq, ts: event.ts };
  switch (event.type) {
    case "scan.started": {
      const profiles = Array.isArray(event.data.profiles) ? event.data.profiles.length : event.data.profiles;
      // The engine only knows the endpoint count after discovery (it sends 0 here).
      const parts = [
        ...(event.data.endpoints > 0 ? [`${formatNumber(event.data.endpoints)} endpoints`] : []),
        `${formatNumber(profiles)} profiles`,
        ...(event.data.dry_run ? ["dry run"] : []),
      ];
      return {
        ...base,
        kind: "phase",
        message: `Scan started against ${event.data.target}`,
        detail: parts.join(" · "),
      };
    }
    case "phase.started":
      return {
        ...base,
        kind: "phase",
        message: `${phaseLabel(event.data.phase)} phase started`,
        ...(event.data.total ? { detail: `${formatNumber(event.data.total)} steps planned` } : {}),
      };
    case "phase.progress": {
      const total = event.data.total ? `/${formatNumber(event.data.total)}` : "";
      const requests = typeof event.data.requests === "number" ? ` · ${formatNumber(event.data.requests)} requests sent` : "";
      return { ...base, kind: "progress", message: `${phaseLabel(event.data.phase)}: ${formatNumber(event.data.done)}${total}${requests}` };
    }
    case "phase.finished": {
      const d = event.data;
      if (d.error || d.cancelled) {
        return {
          ...base,
          kind: "warning",
          message: `${phaseLabel(d.phase)} stopped after ${formatDuration(d.duration_s)}`,
          detail: d.error ?? "cancelled",
        };
      }
      const facts = [
        ...(typeof d.endpoints === "number" ? [`${formatNumber(d.endpoints)} endpoints to test`] : []),
        ...(d.skipped ? [`${formatNumber(d.skipped)} skipped`] : []),
        ...(typeof d.attack_cases === "number" ? [`${formatNumber(d.attack_cases)} attack cases`] : []),
      ];
      return {
        ...base,
        kind: "success",
        message: `${phaseLabel(d.phase)} finished in ${formatDuration(d.duration_s)}`,
        ...(facts.length ? { detail: facts.join(" · ") } : {}),
      };
    }
    case "finding":
      return {
        ...base,
        kind: "finding",
        message: event.data.title,
        detail: event.data.endpoint ?? event.data.path ?? undefined,
        severity: event.data.severity,
        findingId: event.data.id,
      };
    case "log":
      return {
        ...base,
        kind: event.data.level === "warning" ? "warning" : event.data.level === "error" ? "error" : event.data.level === "debug" ? "debug" : "info",
        message: event.data.message,
      };
    case "scan.finished": {
      const s = event.data.stats;
      const status = event.data.status;
      return {
        ...base,
        kind: status === "completed" ? "success" : status === "failed" ? "error" : "warning",
        message: `Scan ${STATUS_META[status].label.toLowerCase()}`,
        detail: `${formatNumber(s.findings)} findings · ${formatNumber(s.requests_sent)} requests · ${formatDuration(s.duration_s)}`,
      };
    }
  }
}

export type ActivityFilter = "all" | "findings" | "problems";

export function filterActivity(items: readonly ActivityItem[], filter: ActivityFilter, showProgress: boolean): ActivityItem[] {
  return items.filter((item) => {
    if (!showProgress && item.kind === "progress") return false;
    if (filter === "findings") return item.kind === "finding";
    if (filter === "problems") return item.kind === "warning" || item.kind === "error";
    return item.kind !== "debug";
  });
}
