/**
 * Deterministic scan "replay" for the mock backend. A timeline of steps
 * mutates a ScanResult and emits ScanEvents with the same payloads as the
 * engine (`chaos_kitten/engine/scanner.py`): scan.started (endpoints: 0) →
 * discovery / baseline / planning / active / triage phases → findings
 * (without exchanges) → scan.finished. Steps in the past run
 * synchronously (history for finished scans); future steps are scheduled so
 * a running scan streams live over SSE.
 */
import type { EndpointCoverage, EventType, FailureKind, Finding, ScanEvent, ScanResult, ScanStatus } from "../types";
import { countBySeverity, emptyStats, iso, maxSeverity, wireFinding } from "./builders";
import type { PlannedFinding } from "./demoLab";

export interface MockScanRecord {
  result: ScanResult;
  events: ScanEvent[];
  listeners: Set<(event: ScanEvent) => void>;
  timers: unknown[];
  currentPhase: string | null;
  phaseStartedAt: number;
  /** Set while a timeline is still scheduled. */
  live: boolean;
}

export type Outcome = "completed" | "incomplete" | "cancelled" | "failed";

export interface TimelineOptions {
  durationMs: number;
  coverage: EndpointCoverage[];
  planned: PlannedFinding[];
  attackCases: number;
  profiles: string[];
  specLabel: string;
  outcome: Outcome;
  /** Fraction of the timeline at which a cancelled/incomplete scan stops. */
  stopAt?: number;
  /** Error message of a failed scan, and its `ScanResult.failure` kind. */
  failure?: string;
  failureKind?: FailureKind;
  dryRun?: boolean;
  budget?: number;
  /** Discovery log line (default: an OpenAPI spec was parsed). */
  discoveryMessage?: string;
}

export interface Scheduler {
  now(): number;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}

interface Step {
  at: number; // ms offset from start
  run: (ts: number) => void;
}

export function newRecord(result: ScanResult): MockScanRecord {
  return { result, events: [], listeners: new Set(), timers: [], currentPhase: null, phaseStartedAt: 0, live: false };
}

export function emit(record: MockScanRecord, type: EventType, data: unknown, ts: number): void {
  const event = {
    seq: record.events.length + 1,
    scan_id: record.result.id,
    type,
    ts: iso(ts),
    data,
  } as ScanEvent;
  record.events.push(event);
  for (const listener of record.listeners) listener(event);
}

function refreshStats(record: MockScanRecord, ts: number): void {
  const r = record.result;
  r.stats.findings = r.findings.length;
  r.stats.by_severity = countBySeverity(r.findings);
  r.stats.duration_s = Math.max(0, Math.round((ts - Date.parse(r.started_at)) / 100) / 10);
}

function finish(record: MockScanRecord, status: ScanStatus, ts: number): void {
  const r = record.result;
  r.status = status;
  r.finished_at = iso(ts);
  refreshStats(record, ts);
  record.currentPhase = null;
  record.live = false;
  emit(
    record,
    "scan.finished",
    {
      status,
      stats: structuredClone(r.stats),
      findings: r.findings.length,
      max_severity: maxSeverity(r.findings),
      errors: r.errors.slice(0, 5),
    },
    ts,
  );
}

function phaseStarted(record: MockScanRecord, phase: string, ts: number) {
  record.currentPhase = phase;
  record.phaseStartedAt = ts;
  emit(record, "phase.started", { phase }, ts);
}

/** `extra`: `{error}`, `{cancelled: true}`, discovery `{endpoints, skipped}`, planning `{attack_cases}`. */
function phaseFinished(record: MockScanRecord, phase: string, ts: number, extra: Record<string, unknown> = {}) {
  const duration_s = Math.round((ts - record.phaseStartedAt) / 10) / 100;
  emit(record, "phase.finished", { phase, duration_s, ...extra }, ts);
  record.currentPhase = null;
}

function log(record: MockScanRecord, level: "info" | "warning" | "error" | "debug", message: string, ts: number) {
  emit(record, "log", { level, message }, ts);
}

function addFinding(record: MockScanRecord, finding: Finding, ts: number) {
  const r = record.result;
  if (r.findings.some((f) => f.id === finding.id)) return;
  r.findings.push(finding);
  // Like the engine: by endpoint key (`POST /mcp`, not one of its `#tool.` rows), else method + path.
  const cov =
    r.coverage.find((c) => c.key === finding.endpoint) ?? r.coverage.find((c) => c.method === finding.method && c.path === finding.path);
  if (cov) cov.findings += 1;
  refreshStats(record, ts);
  emit(record, "finding", wireFinding(finding), ts);
}

/** Split `total` across `n` buckets deterministically (first buckets get the remainder). */
function distribute(total: number, n: number): number[] {
  const base = Math.floor(total / n);
  const rem = total - base * n;
  return Array.from({ length: n }, (_, i) => base + (i < rem ? 1 : 0));
}

export function buildTimeline(record: MockScanRecord, opts: TimelineOptions): Step[] {
  const D = opts.durationMs;
  const r = record.result;
  const steps: Step[] = [];
  const at = (frac: number, run: (ts: number) => void) => steps.push({ at: Math.round(D * frac), run });
  const stopFrac = opts.stopAt ?? 1;
  const active = opts.coverage.filter((c) => !c.skipped_reason);
  const n = opts.coverage.length;
  let stopped = false;

  at(0, (ts) => {
    r.status = "running";
    emit(
      record,
      "scan.started",
      { target: r.target, name: r.name, spec: r.spec_source, endpoints: 0, profiles: opts.profiles, dry_run: opts.dryRun === true },
      ts,
    );
    phaseStarted(record, "discovery", ts);
    log(record, "info", `Loading spec from ${opts.specLabel}`, ts);
  });

  if (opts.outcome === "failed") {
    at(0.35, (ts) => {
      log(record, "info", `Parsed OpenAPI 3.1 '${r.api_title ?? "API"}' — ${n} endpoints, 2 security schemes`, ts);
    });
    at(0.7, (ts) => {
      const message = opts.failure ?? "Scan failed";
      r.errors.push(message);
      r.failure = opts.failureKind ?? "internal";
      log(record, "error", message, ts);
      phaseFinished(record, "discovery", ts, { error: message });
    });
    at(1, (ts) => {
      finish(record, "failed", ts);
    });
    return steps;
  }

  at(0.02, (ts) => {
    r.stats.endpoints = n;
    log(record, "info", opts.discoveryMessage ?? `Parsed OpenAPI 3.0 '${r.api_title ?? "API"}' v1.2.0 — ${n} endpoints, 1 security scheme (bearer)`, ts);
    if (opts.dryRun) log(record, "warning", "Dry run: requests are planned and audited but never sent", ts);
    const skipped = opts.coverage.filter((c) => c.skipped_reason).length;
    phaseFinished(record, "discovery", ts, { endpoints: n - skipped, skipped });
  });

  // ---------------------------------------------------------------- baseline
  at(0.03, (ts) => {
    phaseStarted(record, "baseline", ts);
  });
  opts.coverage.forEach((cov, i) => {
    at(0.03 + (0.15 * (i + 1)) / n, (ts) => {
      if (!cov.skipped_reason) {
        cov.requests += 1;
        if (opts.dryRun) r.stats.requests_blocked += 1;
        else r.stats.requests_sent += 1;
      } else {
        r.stats.requests_blocked += 1;
      }
      emit(record, "phase.progress", { phase: "baseline", done: i + 1, total: n, requests: r.stats.requests_sent }, ts);
    });
  });
  if (!opts.dryRun) {
    for (const p of opts.planned.filter((x) => x.phase === "baseline")) {
      at(0.03 + 0.15 * p.at + 0.001, (ts) => {
        addFinding(record, p.finding, ts);
      });
    }
  }
  at(0.18, (ts) => {
    phaseFinished(record, "baseline", ts);
  });

  // ---------------------------------------------------------------- planning
  at(0.185, (ts) => {
    phaseStarted(record, "planning", ts);
    for (const c of opts.coverage.filter((x) => x.skipped_reason)) {
      log(record, "info", `Skipping ${c.key}: ${c.skipped_reason ?? ""}`, ts);
    }
  });
  at(0.21, (ts) => {
    const split = distribute(opts.attackCases, Math.max(1, active.length));
    active.forEach((c, i) => {
      c.attack_cases = split[i] ?? 0;
    });
    r.stats.attack_cases = opts.attackCases;
    log(
      record,
      "info",
      `Planned ${opts.attackCases.toLocaleString("en-US")} attack cases from ${opts.profiles.length} profiles across ${active.length} endpoints (intensity: medium)`,
      ts,
    );
    phaseFinished(record, "planning", ts, { attack_cases: opts.attackCases });
  });

  // ------------------------------------------------------------------ active
  at(0.22, (ts) => {
    phaseStarted(record, "active", ts);
  });
  const ticks = Math.min(60, Math.max(12, Math.round((D * 0.72) / 600)));
  let lastDone = 0;
  for (let i = 1; i <= ticks; i++) {
    const frac = 0.22 + (0.72 * i) / ticks;
    if (frac > stopFrac) break;
    at(frac, (ts) => {
      if (stopped) return;
      const done = Math.round((opts.attackCases * i) / ticks);
      const delta = done - lastDone;
      lastDone = done;
      const requests = Math.round(delta * 3.4);
      const perEndpoint = distribute(requests, Math.max(1, active.length));
      active.forEach((c, j) => {
        c.requests += perEndpoint[(j + i) % perEndpoint.length] ?? 0;
      });
      if (opts.dryRun) r.stats.requests_blocked += requests;
      else r.stats.requests_sent += requests;
      if (opts.budget && r.stats.requests_sent >= opts.budget) {
        r.stats.requests_blocked += r.stats.requests_sent - opts.budget;
        r.stats.requests_sent = opts.budget;
      }
      emit(record, "phase.progress", { phase: "active", done, total: opts.attackCases, requests: r.stats.requests_sent }, ts);
    });
  }
  at(0.36, (ts) => {
    if (!opts.dryRun && !stopped) {
      log(record, "warning", `${new URL(r.target).host} answered 429 Too Many Requests — pausing 1.5 s (Retry-After)`, ts);
      r.stats.requests_failed += 2;
    }
  });
  at(0.48, (ts) => {
    if (!stopped) log(record, "info", "BOLA checks: replaying objects of identity 'default' as 'user_b'", ts);
  });
  if (!opts.dryRun) {
    for (const p of opts.planned.filter((x) => x.phase === "active")) {
      const frac = 0.22 + 0.72 * p.at;
      if (frac > stopFrac) continue;
      at(frac + 0.001, (ts) => {
        if (!stopped) addFinding(record, p.finding, ts);
      });
    }
  }

  if (opts.outcome === "cancelled") {
    at(stopFrac + 0.002, (ts) => {
      stopped = true;
      log(record, "warning", `Scan cancelled by user — ${lastDone}/${opts.attackCases} attack cases completed`, ts);
      phaseFinished(record, "active", ts, { cancelled: true });
      finish(record, "cancelled", ts);
    });
    return steps;
  }

  if (opts.outcome === "incomplete") {
    at(stopFrac + 0.002, (ts) => {
      stopped = true;
      const message = `Request budget exhausted (${(opts.budget ?? r.stats.requests_sent).toLocaleString("en-US")} requests) — ${opts.attackCases - lastDone} attack cases were not run`;
      r.warnings.push(message);
      log(record, "warning", message, ts);
      phaseFinished(record, "active", ts);
      phaseStarted(record, "triage", ts);
    });
    at(stopFrac + 0.02, (ts) => {
      phaseFinished(record, "triage", ts);
      finish(record, "incomplete", ts);
    });
    return steps;
  }

  at(0.94, (ts) => {
    phaseFinished(record, "active", ts);
    phaseStarted(record, "triage", ts);
    const raw = Math.round(r.findings.length * 1.35);
    log(record, "info", `Deduplicated ${raw} raw findings → ${r.findings.length} unique`, ts);
  });
  at(0.99, (ts) => {
    phaseFinished(record, "triage", ts);
  });
  at(1, (ts) => {
    finish(record, "completed", ts);
  });
  return steps.sort((a, b) => a.at - b.at);
}

/**
 * Execute a timeline that started at `startedAt`: steps already in the past
 * run now (timestamped in the past), later ones are scheduled.
 */
export function runTimeline(record: MockScanRecord, steps: Step[], startedAt: number, scheduler: Scheduler): void {
  const elapsed = scheduler.now() - startedAt;
  const sorted = [...steps].sort((a, b) => a.at - b.at);
  record.live = sorted.some((s) => s.at > elapsed);
  for (const step of sorted) {
    if (step.at <= elapsed) {
      step.run(startedAt + step.at);
    } else {
      const handle = scheduler.setTimeout(() => {
        record.timers = record.timers.filter((t) => t !== handle);
        if (record.result.status === "cancelled" && step.at > 0) return;
        step.run(startedAt + step.at);
      }, step.at - elapsed);
      record.timers.push(handle);
    }
  }
}

/** Stop a live scan now (user cancel). */
export function cancelLive(record: MockScanRecord, scheduler: Scheduler): void {
  for (const t of record.timers) scheduler.clearTimeout(t);
  record.timers = [];
  const ts = scheduler.now();
  const phase = record.currentPhase;
  log(record, "warning", "the scan was cancelled; the result is partial", ts);
  if (phase) phaseFinished(record, phase, ts, { cancelled: true });
  finish(record, "cancelled", ts);
}

export function blankResult(init: Pick<ScanResult, "id" | "name" | "target" | "spec_source" | "api_title" | "profiles"> & {
  started: number;
  coverage: EndpointCoverage[];
}): ScanResult {
  return {
    id: init.id,
    name: init.name,
    status: "pending",
    target: init.target,
    spec_source: init.spec_source,
    api_title: init.api_title,
    started_at: iso(init.started),
    finished_at: null,
    tool_version: "1.0.0",
    config_digest: init.id.slice(-6) + "9f3e1c0a",
    profiles: init.profiles,
    coverage: init.coverage,
    findings: [],
    stats: emptyStats(),
    errors: [],
    warnings: [],
    failure: null,
  };
}
