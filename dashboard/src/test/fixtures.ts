import { emptyStats, finding, type FindingInput } from "../api/mock/builders";
import type { Finding, ScanEvent, ScanStats } from "../api/types";

/** A realistic finding with sensible defaults; override any field. */
export function makeFinding(overrides: Partial<FindingInput> = {}): Finding {
  return finding({
    rule_id: "sqli.error",
    title: "SQL injection in POST /api/login (username)",
    category: "injection",
    severity: "critical",
    confidence: "certain",
    description: "The `username` field is concatenated into a SQL query.",
    method: "POST",
    path: "/api/login",
    parameter: "username",
    location: "body",
    payload: "'",
    evidence: { summary: "SQLite error signature in the response.", matched: ["sqlite3.OperationalError"], exchanges: [], baseline: null },
    remediation: "Use parameterised queries.",
    cwe: ["CWE-89"],
    owasp: ["API8:2023"],
    tags: ["sqli"],
    detected_at: "2026-12-13T10:00:00Z",
    ...overrides,
  });
}

export function makeStats(overrides: Partial<ScanStats> = {}): ScanStats {
  return { ...emptyStats(), ...overrides };
}

type EventOf<K extends ScanEvent["type"]> = Extract<ScanEvent, { type: K }>;

/** Build a typed ScanEvent. */
export function makeEvent<K extends ScanEvent["type"]>(type: K, seq: number, data: EventOf<K>["data"]): ScanEvent {
  return { seq, scan_id: "scan-1", type, ts: `2026-12-13T10:00:${String(seq % 60).padStart(2, "0")}Z`, data } as ScanEvent;
}
