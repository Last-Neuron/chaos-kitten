/**
 * Helpers that build realistic, fully-typed fixture objects for the
 * in-browser mock backend (demo + screenshots + component tests).
 */
import type {
  Body,
  Confidence,
  EndpointCoverage,
  Evidence,
  Exchange,
  Finding,
  HeaderList,
  ParamLocation,
  ScanStats,
  Severity,
} from "../types";

export const TOOL_VERSION = "1.0.0";
export const USER_AGENT = `chaos-kitten/${TOOL_VERSION} (+https://github.com/Last-Neuron/chaos-kitten)`;

/** FNV-1a based deterministic hex id (stand-in for the server's sha256 fingerprints). */
export function hexId(seed: string, length = 16): string {
  let out = "";
  let round = 0;
  while (out.length < length) {
    let h = 0x811c9dc5 ^ round;
    const s = `${seed}#${round}`;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    out += (h >>> 0).toString(16).padStart(8, "0");
    round++;
  }
  return out.slice(0, length);
}

export function findingId(rule: string, method: string | null, path: string | null, location: string | null, parameter: string | null): string {
  return hexId([rule, (method ?? "").toUpperCase(), path ?? "", location ?? "", parameter ?? ""].join("\u001f"));
}

export function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function httpDate(ms: number): string {
  return new Date(ms).toUTCString();
}

export function emptyBySeverity(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function emptyStats(): ScanStats {
  return {
    endpoints: 0,
    attack_cases: 0,
    requests_sent: 0,
    requests_blocked: 0,
    requests_failed: 0,
    findings: 0,
    by_severity: emptyBySeverity(),
    duration_s: 0,
  };
}

export interface ExchangeInput {
  method: string;
  base: string;
  path: string;
  /** Concrete path with parameters filled in (defaults to `path`). */
  url_path?: string;
  query?: HeaderList;
  headers?: HeaderList;
  body?: string;
  bodySpec?: Body | null;
  identity?: string | null;
  status: number;
  reason: string;
  resHeaders?: HeaderList;
  resBody: string;
  contentType?: string;
  elapsedMs?: number;
  at: number;
  seed: string;
}

function encodeQuery(query: HeaderList): string {
  if (query.length === 0) return "";
  return (
    "?" +
    query
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v).replace(/%20/g, "+")}`)
      .join("&")
  );
}

export function exchange(input: ExchangeInput): Exchange {
  const identity = input.identity === undefined ? "default" : input.identity;
  const query = input.query ?? [];
  const reqHeaders: HeaderList = [
    ["User-Agent", USER_AGENT],
    ["Accept", "application/json, text/html;q=0.9, */*;q=0.8"],
  ];
  if (identity) reqHeaders.push(["Authorization", "Bearer [REDACTED]"]);
  if (input.body) reqHeaders.push(["Content-Type", "application/json"]);
  reqHeaders.push(...(input.headers ?? []));
  const contentType = input.contentType ?? "application/json";
  const resHeaders: HeaderList = input.resHeaders ?? [
    ["Server", "Werkzeug/3.0.4 Python/3.12.7"],
    ["Date", httpDate(input.at)],
    ["Content-Type", contentType.includes("charset") ? contentType : `${contentType}; charset=utf-8`],
    ["Content-Length", String(new TextEncoder().encode(input.resBody).length)],
    ["Connection", "close"],
  ];
  const urlPath = input.url_path ?? input.path;
  const elapsed = input.elapsedMs ?? 12 + (parseInt(hexId(input.seed, 4), 16) % 60);
  return {
    id: hexId(`ex:${input.seed}`, 12),
    spec: {
      method: input.method,
      path: input.path,
      path_params: {},
      query,
      headers: {},
      cookies: {},
      body: input.bodySpec ?? (input.body ? { kind: "json", value: safeJson(input.body) } : null),
      identity,
      follow_redirects: null,
      retry: true,
      timeout: null,
      destructive: false,
      tags: {},
    },
    request: {
      method: input.method,
      url: `${input.base}${urlPath}${encodeQuery(query)}`,
      headers: reqHeaders,
      body: input.body ?? "",
      body_truncated: false,
    },
    response: {
      status: input.status,
      reason: input.reason,
      http_version: "HTTP/1.1",
      headers: resHeaders,
      body: input.resBody,
      body_truncated: false,
      body_size: new TextEncoder().encode(input.resBody).length,
      final_url: `${input.base}${urlPath}${encodeQuery(query)}`,
      redirect_chain: [],
      elapsed_ms: elapsed,
    },
    error_kind: "none",
    error: null,
    attempts: 1,
    started_at: iso(input.at),
    wall_ms: elapsed + 3.4,
  };
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

export interface FindingInput {
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  method: string | null;
  path: string | null;
  parameter?: string | null;
  location?: ParamLocation | null;
  payload?: string | null;
  evidence: Evidence;
  remediation: string;
  references?: string[];
  cwe?: string[];
  owasp?: string[];
  profile_id?: string | null;
  poc?: string | null;
  tags?: string[];
  detected_at: string;
}

export function finding(input: FindingInput): Finding {
  const parameter = input.parameter ?? null;
  const location = input.location ?? null;
  return {
    id: findingId(input.rule_id, input.method, input.path, location, parameter),
    rule_id: input.rule_id,
    title: input.title,
    category: input.category,
    severity: input.severity,
    confidence: input.confidence,
    description: input.description,
    method: input.method,
    path: input.path,
    parameter,
    location,
    payload: input.payload ?? null,
    evidence: input.evidence,
    remediation: input.remediation,
    references: input.references ?? [],
    cwe: input.cwe ?? [],
    owasp: input.owasp ?? [],
    profile_id: input.profile_id ?? null,
    poc: input.poc ?? null,
    tags: input.tags ?? [],
    detected_at: input.detected_at,
    endpoint: input.method && input.path ? `${input.method.toUpperCase()} ${input.path}` : input.path,
  };
}

/** POSIX shell single-quoting, same as Python's `shlex.quote`. */
export function shQuote(value: string): string {
  if (value === "") return "''";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(value)) return value;
  return `'${value.replace(/'/g, `'"'"'`)}'`;
}

export function curl(method: string, url: string, opts: { headers?: HeaderList; body?: string; auth?: boolean } = {}): string {
  const parts = ["curl", "-i", "-X", method, shQuote(url)];
  if (opts.auth !== false) parts.push("-H", shQuote("Authorization: Bearer $TOKEN"));
  for (const [k, v] of opts.headers ?? []) parts.push("-H", shQuote(`${k}: ${v}`));
  if (opts.body !== undefined) {
    parts.push("-H", shQuote("Content-Type: application/json"), "--data-raw", shQuote(opts.body));
  }
  return parts.join(" ");
}

export function coverage(method: string, path: string, requiresAuth: boolean, skipped: string | null = null): EndpointCoverage {
  return {
    key: `${method} ${path}`,
    method,
    path,
    requires_auth: requiresAuth,
    requests: 0,
    attack_cases: 0,
    findings: 0,
    skipped_reason: skipped,
    notes: [],
  };
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const out = emptyBySeverity();
  for (const f of findings) out[f.severity] += 1;
  return out;
}

export function maxSeverity(findings: readonly Finding[]): Severity | null {
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  for (const sev of order) if (findings.some((f) => f.severity === sev)) return sev;
  return null;
}

/** A finding as streamed in `finding` events: no exchanges. */
/**
 * A finding as the engine streams it in `finding` events: the evidence keys
 * `exchanges` and `baseline` are left out entirely (`engine/context.py::finding_event_data`).
 */
export function wireFinding(f: Finding): Omit<Finding, "evidence"> & { evidence: Pick<Finding["evidence"], "summary" | "matched"> } {
  return { ...f, evidence: { summary: f.evidence.summary, matched: [...f.evidence.matched] } };
}
