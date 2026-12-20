import type { Finding, ScanEvent, ScanStartedData, ScanStats, ScanStatus } from "../api/types";

/** `stopped`: interrupted by a cancel (not a failure of the phase itself). */
export type PhaseStatus = "pending" | "running" | "done" | "error" | "stopped";

export interface PhaseState {
  name: string;
  status: PhaseStatus;
  done: number;
  total: number | null;
  durationS: number | null;
  error: string | null;
}

export interface LiveState {
  events: ScanEvent[];
  phases: PhaseState[];
  currentPhase: string | null;
  findings: Finding[];
  requests: number | null;
  started: ScanStartedData | null;
  finished: { status: ScanStatus; stats: ScanStats } | null;
  lastSeq: number;
}

/**
 * Phases every scan goes through, in engine order (`engine/phases/__init__.py`).
 * Optional ones (fuzz, stateful, race) and `triage` (AI review, a no-op
 * without an LLM) are added when they start.
 */
export const CORE_PHASES = ["discovery", "baseline", "planning", "active"] as const;

export const PHASE_LABELS: Record<string, string> = {
  discovery: "Discovery",
  baseline: "Baseline",
  planning: "Planning",
  active: "Attacking",
  fuzz: "Fuzzing",
  stateful: "Stateful",
  race: "Race tests",
  triage: "Triage",
};

export const PHASE_HINTS: Record<string, string> = {
  discovery: "Sniffing the spec and mapping endpoints",
  baseline: "One benign request per endpoint (and passive checks)",
  planning: "Choosing which toys to bat at which parameters",
  active: "Pouncing: payloads against every injection point",
  fuzz: "Schema-aware chaos",
  stateful: "Multi-step flows",
  race: "Synchronised request bursts",
  triage: "Reviewing findings (with the AI assistant, when one is configured)",
};

const WEIGHTS: Record<string, number> = {
  discovery: 4,
  baseline: 14,
  planning: 4,
  active: 66,
  fuzz: 12,
  stateful: 10,
  race: 6,
  triage: 3,
};

const MAX_EVENTS = 2000;

export function phaseLabel(name: string): string {
  return PHASE_LABELS[name] ?? name.charAt(0).toUpperCase() + name.slice(1);
}

export function initialLiveState(): LiveState {
  return {
    events: [],
    phases: CORE_PHASES.map((name) => ({ name, status: "pending", done: 0, total: null, durationS: null, error: null })),
    currentPhase: null,
    findings: [],
    requests: null,
    started: null,
    finished: null,
    lastSeq: 0,
  };
}

function upsertPhase(phases: PhaseState[], name: string, patch: Partial<PhaseState>): PhaseState[] {
  const index = phases.findIndex((p) => p.name === name);
  if (index >= 0) {
    return phases.map((p, i) => (i === index ? { ...p, ...patch } : p));
  }
  const fresh: PhaseState = { name, status: "pending", done: 0, total: null, durationS: null, error: null, ...patch };
  // Phases arrive in execution order, so new ones go after the last started one.
  const lastStarted = phases.reduce((last, p, i) => (p.status === "pending" ? last : i), -1);
  const at = lastStarted + 1;
  return [...phases.slice(0, at), fresh, ...phases.slice(at)];
}

/** Pure reducer: fold one ScanEvent into the live view state. */
export function liveReducer(state: LiveState, event: ScanEvent): LiveState {
  if (event.seq <= state.lastSeq) return state;
  const events = state.events.length >= MAX_EVENTS ? [...state.events.slice(-MAX_EVENTS + 1), event] : [...state.events, event];
  const next: LiveState = { ...state, events, lastSeq: event.seq };
  switch (event.type) {
    case "scan.started":
      next.started = event.data;
      break;
    case "phase.started": {
      // A new phase implies earlier running phases are done (missed events).
      const phases = next.phases.map((p) => (p.status === "running" ? { ...p, status: "done" as const } : p));
      next.phases = upsertPhase(phases, event.data.phase, { status: "running", total: event.data.total ?? null, done: 0 });
      next.currentPhase = event.data.phase;
      break;
    }
    case "phase.progress":
      next.phases = upsertPhase(next.phases, event.data.phase, {
        status: "running",
        done: event.data.done,
        total: event.data.total ?? null,
      });
      next.currentPhase = event.data.phase;
      if (typeof event.data.requests === "number") next.requests = event.data.requests;
      break;
    case "phase.finished": {
      const error = event.data.error ?? (event.data.cancelled ? "cancelled" : null);
      next.phases = upsertPhase(next.phases, event.data.phase, {
        status: event.data.error ? "error" : event.data.cancelled ? "stopped" : "done",
        durationS: event.data.duration_s,
        error,
      });
      if (next.currentPhase === event.data.phase) next.currentPhase = null;
      break;
    }
    case "finding":
      if (!next.findings.some((f) => f.id === event.data.id)) next.findings = [...next.findings, event.data];
      break;
    case "scan.finished":
      next.finished = { status: event.data.status, stats: event.data.stats };
      next.currentPhase = null;
      next.requests = event.data.stats.requests_sent;
      // A phase still "running" missed its phase.finished (e.g. a synthetic finish).
      next.phases = next.phases.map((p) => (p.status === "running" ? { ...p, status: "done" as const } : p));
      break;
    case "log":
      break;
  }
  return next;
}

/** Fraction 0..1 of the whole scan, weighted by typical phase cost. */
export function overallProgress(state: LiveState): number {
  if (state.finished) return 1;
  let total = 0;
  let done = 0;
  for (const phase of state.phases) {
    const w = WEIGHTS[phase.name] ?? 5;
    total += w;
    if (phase.status === "done" || phase.status === "error" || phase.status === "stopped") done += w;
    else if (phase.status === "running") {
      const frac = phase.total && phase.total > 0 ? Math.min(1, phase.done / phase.total) : 0.3;
      done += w * frac;
    }
  }
  return total === 0 ? 0 : Math.min(0.995, done / total);
}

export function currentPhaseState(state: LiveState): PhaseState | null {
  if (!state.currentPhase) return null;
  return state.phases.find((p) => p.name === state.currentPhase) ?? null;
}

/** Merge persisted findings with live ones (live first-seen order preserved, full objects win). */
export function mergeFindings(stored: readonly Finding[], live: readonly Finding[]): Finding[] {
  const byId = new Map<string, Finding>();
  for (const f of live) byId.set(f.id, f);
  for (const f of stored) byId.set(f.id, f);
  return [...byId.values()];
}
