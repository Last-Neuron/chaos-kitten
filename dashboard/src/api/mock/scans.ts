/** The mock backend's initial scans: every status, realistic numbers. */
import type { EndpointCoverage, Finding, ParamLocation, Severity, Confidence } from "../types";
import { coverage, curl, exchange, finding, hexId, iso } from "./builders";
import { agenticMcpCoverage, mcpFindings } from "./agentic";
import { DEMO_SPEC, DEMO_TARGET, DEMO_TITLE, demoCoverage, demoFindings, type PlannedFinding } from "./demoLab";
import { PROFILES } from "./profiles";
import { blankResult, buildTimeline, newRecord, runTimeline, type MockScanRecord, type Scheduler, type TimelineOptions } from "./simulation";

const MIN = 60_000;
const HOUR = 60 * MIN;

/** `20261208-065300-ab12cd`, like `scan_id_new()`. */
export function scanIdFor(ms: number, seed: string): string {
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}-${hexId(seed, 6)}`;
}

export const DEFAULT_PROFILE_IDS = PROFILES.filter((p) => p.default_enabled).map((p) => p.id);

export interface ScanSeed {
  id?: string;
  name: string | null;
  target: string;
  specSource: string | null;
  apiTitle: string | null;
  started: number;
  coverage: EndpointCoverage[];
  timeline: Omit<TimelineOptions, "coverage">;
}

export function materialize(seed: ScanSeed, scheduler: Scheduler): MockScanRecord {
  const id = seed.id ?? scanIdFor(seed.started, `${seed.name ?? ""}${seed.target}`);
  const record = newRecord(
    blankResult({
      id,
      name: seed.name,
      target: seed.target,
      spec_source: seed.specSource,
      api_title: seed.apiTitle,
      profiles: seed.timeline.profiles,
      started: seed.started,
      coverage: seed.coverage,
    }),
  );
  const steps = buildTimeline(record, { ...seed.timeline, coverage: seed.coverage });
  runTimeline(record, steps, seed.started, scheduler);
  return record;
}

// ------------------------------------------------------------ small helpers

interface Simple {
  rule: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  method: string;
  path: string;
  urlPath?: string;
  parameter?: string;
  location?: ParamLocation;
  payload?: string;
  description: string;
  summary: string;
  matched: string[];
  status: number;
  reason: string;
  resBody: string;
  contentType?: string;
  resHeaders?: [string, string][];
  remediation: string;
  cwe: string[];
  owasp: string[];
  profile?: string;
  refs?: string[];
}

function simple(base: string, ts: number, s: Simple): Finding {
  return finding({
    rule_id: s.rule,
    title: s.title,
    category: s.category,
    severity: s.severity,
    confidence: s.confidence,
    description: s.description,
    method: s.method,
    path: s.path,
    parameter: s.parameter ?? null,
    location: s.location ?? null,
    payload: s.payload ?? null,
    evidence: {
      summary: s.summary,
      matched: s.matched,
      exchanges: [
        exchange({
          method: s.method,
          base,
          path: s.path,
          url_path: s.urlPath ?? s.path,
          status: s.status,
          reason: s.reason,
          resBody: s.resBody,
          ...(s.contentType ? { contentType: s.contentType } : {}),
          ...(s.resHeaders ? { resHeaders: s.resHeaders } : {}),
          at: ts,
          seed: `${base}${s.rule}${s.path}`,
        }),
      ],
      baseline: null,
    },
    remediation: s.remediation,
    references: s.refs ?? [],
    cwe: s.cwe,
    owasp: s.owasp,
    profile_id: s.profile ?? null,
    poc: curl(s.method, `${base}${s.urlPath ?? s.path}`),
    detected_at: iso(ts),
  });
}

function planned(list: { f: Finding; phase: "baseline" | "active"; at: number }[]): PlannedFinding[] {
  return list.map((x) => ({ finding: x.f, phase: x.phase, at: x.at }));
}

// ------------------------------------------------------------------ fixtures

export function demoSeed(opts: {
  name: string;
  started: number;
  durationMs: number;
  profiles?: string[];
  outcome?: TimelineOptions["outcome"];
  dryRun?: boolean;
  target?: string;
  filter?: (f: Finding) => boolean;
  attackCases?: number;
  id?: string;
  passive?: boolean;
  /** MCP servers to scan (`target.mcp_endpoints`), e.g. `["/mcp", "/mcp-secure"]`. */
  mcpEndpoints?: string[];
  /** No spec: an MCP-only scan (the engine then scans the MCP servers alone). */
  mcpOnly?: boolean;
  /** Credentials for the default identity (`/mcp-secure` needs them). Default true. */
  authenticated?: boolean;
  destructive?: boolean;
}): ScanSeed {
  const target = opts.target ?? DEMO_TARGET;
  const profiles = opts.profiles ?? DEFAULT_PROFILE_IDS;
  const mcp = opts.mcpEndpoints ?? [];
  const mcpOnly = opts.mcpOnly === true && mcp.length > 0;
  const authenticated = opts.authenticated !== false;
  let findings = [
    ...(mcpOnly ? [] : demoFindings(target, opts.started, opts.durationMs, { mcpTools: mcp.length > 0 })),
    ...mcpFindings(target, opts.started, opts.durationMs, mcp, { authenticated }),
  ];
  findings = findings.filter((p) => {
    if (opts.filter && !opts.filter(p.finding)) return false;
    if (p.finding.profile_id) return profiles.includes(p.finding.profile_id);
    return opts.passive !== false;
  });
  const mcpRows = agenticMcpCoverage(mcp, { authenticated, destructive: opts.destructive === true });
  const specSource = mcpOnly ? `mcp:${mcp.join(",")}` : DEMO_SPEC;
  const tools = mcpRows.filter((c) => c.mcp?.kind === "tool").length;
  return {
    ...(opts.id ? { id: opts.id } : {}),
    name: opts.name,
    target,
    specSource,
    apiTitle: mcpOnly ? "Vulnerable Kitten Lab" : DEMO_TITLE,
    started: opts.started,
    coverage: [...(mcpOnly ? [] : demoCoverage()), ...mcpRows],
    timeline: {
      durationMs: opts.durationMs,
      planned: findings,
      attackCases: opts.attackCases ?? 486,
      profiles,
      specLabel: specSource,
      outcome: opts.outcome ?? "completed",
      ...(opts.dryRun ? { dryRun: true } : {}),
      ...(mcpOnly ? { discoveryMessage: `Listed ${tools} MCP tools on ${mcp.join(", ")} (initialize + tools/list)` } : {}),
    },
  };
}

function petstoreSeed(started: number): ScanSeed {
  const base = "http://localhost:8080/api/v3";
  const paths: [string, string, boolean][] = [
    ["PUT", "/pet", true],
    ["POST", "/pet", true],
    ["GET", "/pet/findByStatus", true],
    ["GET", "/pet/findByTags", true],
    ["GET", "/pet/{petId}", true],
    ["POST", "/pet/{petId}", true],
    ["POST", "/pet/{petId}/uploadImage", true],
    ["GET", "/store/inventory", true],
    ["POST", "/store/order", false],
    ["GET", "/store/order/{orderId}", false],
    ["POST", "/user", false],
    ["POST", "/user/createWithList", false],
    ["GET", "/user/login", false],
    ["GET", "/user/logout", false],
    ["GET", "/user/{username}", false],
    ["PUT", "/user/{username}", false],
  ];
  const cov = [
    ...paths.map(([m, p, a]) => coverage(m, p, a)),
    coverage("DELETE", "/pet/{petId}", true, "destructive mode is off (DELETE requests are never sent)"),
    coverage("DELETE", "/store/order/{orderId}", false, "destructive mode is off (DELETE requests are never sent)"),
    coverage("DELETE", "/user/{username}", false, "destructive mode is off (DELETE requests are never sent)"),
  ];
  const D = 140_000;
  const t = (phase: "baseline" | "active", frac: number) => started + D * (phase === "baseline" ? 0.03 + frac * 0.15 : 0.22 + frac * 0.72);
  const jetty: [string, string][] = [
    ["Server", "Jetty(9.4.53.v20231009)"],
    ["Content-Type", "application/json"],
    ["Access-Control-Allow-Origin", "*"],
    ["Access-Control-Allow-Methods", "GET, POST, DELETE, PUT"],
  ];
  const list = planned([
    {
      phase: "baseline",
      at: 0.2,
      f: simple(base, t("baseline", 0.2), {
        rule: "headers.missing",
        title: "Missing security headers",
        category: "misconfiguration",
        severity: "low",
        confidence: "certain",
        method: "GET",
        path: "/store/inventory",
        description: "Responses do not include X-Content-Type-Options or Content-Security-Policy.",
        summary: "2 recommended security headers are absent on 16/16 probed endpoints.",
        matched: ["X-Content-Type-Options", "Content-Security-Policy"],
        status: 200,
        reason: "OK",
        resBody: '{"approved": 50, "placed": 100, "delivered": 50}',
        resHeaders: jetty,
        remediation: "Add `X-Content-Type-Options: nosniff` and a restrictive Content-Security-Policy.",
        cwe: ["CWE-693"],
        owasp: ["API8:2023 Security Misconfiguration"],
      }),
    },
    {
      phase: "baseline",
      at: 0.25,
      f: simple(base, t("baseline", 0.25), {
        rule: "info.server_banner",
        title: "Server version disclosed in Server header",
        category: "misconfiguration",
        severity: "info",
        confidence: "certain",
        method: "GET",
        path: "/store/inventory",
        description: "The Server header reveals Jetty 9.4.53.",
        summary: "Server: Jetty(9.4.53.v20231009)",
        matched: ["Jetty(9.4.53.v20231009)"],
        status: 200,
        reason: "OK",
        resBody: '{"approved": 50, "placed": 100, "delivered": 50}',
        resHeaders: jetty,
        remediation: "Suppress the Server header (`sendServerVersion=false`).",
        cwe: ["CWE-200"],
        owasp: ["API8:2023 Security Misconfiguration"],
      }),
    },
    {
      phase: "active",
      at: 0.12,
      f: simple(base, t("active", 0.12), {
        rule: "cors.wildcard",
        title: "CORS allows any origin (no credentials)",
        category: "misconfiguration",
        severity: "info",
        confidence: "certain",
        method: "GET",
        path: "/pet/findByStatus",
        parameter: "Origin",
        location: "header",
        payload: "https://evil.chaos-kitten.test",
        description: "`Access-Control-Allow-Origin: *` without credentials. Acceptable for public data; review if responses are user-specific.",
        summary: "Wildcard ACAO without Allow-Credentials.",
        matched: ["Access-Control-Allow-Origin: *"],
        status: 200,
        reason: "OK",
        resBody: '[{"id": 10, "name": "doggie", "status": "available"}]',
        resHeaders: jetty,
        remediation: "Restrict origins if any endpoint returns user-specific data.",
        cwe: ["CWE-942"],
        owasp: ["API8:2023 Security Misconfiguration"],
        profile: "cors-misconfiguration",
      }),
    },
    {
      phase: "active",
      at: 0.3,
      f: simple(base, t("active", 0.3), {
        rule: "errors.stack_trace",
        title: "Java exception details in error response",
        category: "data-exposure",
        severity: "low",
        confidence: "firm",
        method: "GET",
        path: "/pet/{petId}",
        urlPath: "/pet/abc",
        parameter: "petId",
        location: "path",
        payload: "abc",
        description: "A non-numeric id returns the Java exception class and message.",
        summary: "java.lang.NumberFormatException in a 400 response.",
        matched: ["java.lang.NumberFormatException"],
        status: 400,
        reason: "Bad Request",
        resBody: '{"code": 400, "message": "Input error: unable to convert input to io.swagger.petstore.model.Pet: java.lang.NumberFormatException: For input string: \\"abc\\""}',
        resHeaders: jetty,
        remediation: "Return generic validation errors without exception class names.",
        cwe: ["CWE-209"],
        owasp: ["API8:2023 Security Misconfiguration"],
      }),
    },
  ]);
  return {
    name: "Petstore v3 — exploratory",
    target: base,
    specSource: "http://localhost:8080/api/v3/openapi.json",
    apiTitle: "Swagger Petstore - OpenAPI 3.0",
    started,
    coverage: cov,
    timeline: {
      durationMs: D,
      planned: list,
      attackCases: 302,
      profiles: DEFAULT_PROFILE_IDS,
      specLabel: "http://localhost:8080/api/v3/openapi.json",
      outcome: "cancelled",
      stopAt: 0.5,
    },
  };
}

function inventorySeed(started: number): ScanSeed {
  const base = "http://localhost:8000";
  const cov = [
    coverage("GET", "/api/v2/items", false),
    coverage("POST", "/api/v2/items", true),
    coverage("GET", "/api/v2/items/{itemId}", false),
    coverage("PATCH", "/api/v2/items/{itemId}", true),
    coverage("GET", "/api/v2/warehouses", true),
    coverage("GET", "/api/v2/warehouses/{warehouseId}", true),
    coverage("GET", "/api/v2/warehouses/{warehouseId}/stock", true),
    coverage("POST", "/api/v2/transfers", true),
    coverage("GET", "/api/v2/transfers/{transferId}", true),
    coverage("GET", "/api/v2/reports/export", true),
    coverage("POST", "/api/v2/auth/token", false),
    coverage("GET", "/api/v2/health", false),
  ];
  const D = 312_000;
  const t = (frac: number) => started + D * (0.22 + frac * 0.72);
  const list = planned([
    {
      phase: "baseline",
      at: 0.3,
      f: simple(base, started + D * 0.08, {
        rule: "headers.missing",
        title: "Missing security headers",
        category: "misconfiguration",
        severity: "low",
        confidence: "certain",
        method: "GET",
        path: "/api/v2/items",
        description: "Responses lack X-Content-Type-Options and Content-Security-Policy.",
        summary: "2 recommended security headers are absent on 12/12 endpoints.",
        matched: ["X-Content-Type-Options", "Content-Security-Policy"],
        status: 200,
        reason: "OK",
        resBody: '{"items": [{"id": "itm_01", "sku": "CK-LASER-01", "qty": 120}], "next": null}',
        remediation: "Add standard security headers in middleware.",
        cwe: ["CWE-693"],
        owasp: ["API8:2023 Security Misconfiguration"],
      }),
    },
    {
      phase: "active",
      at: 0.08,
      f: simple(base, t(0.08), {
        rule: "sqli.error",
        title: "SQL injection in GET /api/v2/items (sort)",
        category: "injection",
        severity: "critical",
        confidence: "firm",
        method: "GET",
        path: "/api/v2/items",
        parameter: "sort",
        location: "query",
        payload: "qty'",
        description: "The `sort` parameter is interpolated into ORDER BY. A quote triggers a PostgreSQL syntax error absent from the baseline.",
        summary: "PostgreSQL error signature in the attack response, absent from baseline.",
        matched: ["psycopg2.errors.SyntaxError", "unterminated quoted identifier"],
        status: 500,
        reason: "Internal Server Error",
        resBody: '{"detail": "psycopg2.errors.SyntaxError: unterminated quoted identifier at or near \\"\\"qty\'\\" LINE 1: ...FROM items ORDER BY \\"qty\'..."}',
        remediation: "Map `sort` to an allow-list of column names; never interpolate identifiers.",
        cwe: ["CWE-89"],
        owasp: ["A03:2021 Injection"],
        profile: "sql-injection",
      }),
    },
    {
      phase: "active",
      at: 0.2,
      f: simple(base, t(0.2), {
        rule: "bola.enumeration",
        title: "Possible BOLA: adjacent warehouse ids are readable",
        category: "access-control",
        severity: "high",
        confidence: "tentative",
        method: "GET",
        path: "/api/v2/warehouses/{warehouseId}",
        urlPath: "/api/v2/warehouses/1002",
        parameter: "warehouseId",
        location: "path",
        payload: "1002",
        description: "No second identity was configured, so ownership could not be proven. Adjacent ids (1001 → 1002, 1003) returned distinct objects for the same user. Configure `user_b` to confirm.",
        summary: "3 adjacent ids returned 200 with distinct objects.",
        matched: ['"id": 1002', '"manager": "dana@example.com"'],
        status: 200,
        reason: "OK",
        resBody: '{"id": 1002, "name": "Rotterdam DC", "manager": "dana@example.com", "capacity": 18000}',
        remediation: "Scope warehouse lookups to the caller's organisation.",
        cwe: ["CWE-639"],
        owasp: ["API1:2023 Broken Object Level Authorization"],
        profile: "bola",
      }),
    },
  ]);
  return {
    name: "Inventory API — nightly",
    target: base,
    specSource: "http://localhost:8000/openapi.json",
    apiTitle: "Inventory Service",
    started,
    coverage: cov,
    timeline: {
      durationMs: D,
      planned: list,
      attackCases: 940,
      profiles: DEFAULT_PROFILE_IDS,
      specLabel: "http://localhost:8000/openapi.json",
      outcome: "incomplete",
      stopAt: 0.62,
      budget: 2000,
    },
  };
}

function usersServiceSeed(started: number): ScanSeed {
  const cov = [
    coverage("GET", "/v1/users", true),
    coverage("POST", "/v1/users", true),
    coverage("GET", "/v1/users/{userId}", true),
    coverage("PATCH", "/v1/users/{userId}", true),
    coverage("GET", "/v1/users/{userId}/sessions", true),
    coverage("POST", "/v1/sessions", false),
    coverage("POST", "/v1/password-reset", false),
    coverage("GET", "/v1/me", true),
    coverage("GET", "/healthz", false),
  ];
  return {
    name: "Users service (hardened)",
    target: "http://localhost:8001",
    specSource: "services/users/openapi.yaml",
    apiTitle: "Users Service",
    started,
    coverage: cov,
    timeline: {
      durationMs: 71_000,
      planned: [],
      attackCases: 214,
      profiles: DEFAULT_PROFILE_IDS,
      specLabel: "services/users/openapi.yaml",
      outcome: "completed",
    },
  };
}

function paymentsFailedSeed(started: number): ScanSeed {
  return {
    name: "Payments API (staging)",
    target: "https://payments.staging.example.com",
    specSource: "https://payments.staging.example.com/openapi.json",
    apiTitle: "Payments API",
    started,
    coverage: [],
    timeline: {
      durationMs: 2_400,
      planned: [],
      attackCases: 0,
      profiles: DEFAULT_PROFILE_IDS,
      specLabel: "https://payments.staging.example.com/openapi.json",
      outcome: "failed",
      // The engine's wording (`chaos_kitten/engine/scanner.py` + `http/auth.py`).
      failure: "authentication failed: login for identity 'default' failed: HTTP 401 (Check the login path, body and credentials.)",
      failureKind: "auth",
    },
  };
}

/** All initial scans, newest first. The first one is live (running). */
export function initialScans(scheduler: Scheduler): MockScanRecord[] {
  const now = scheduler.now();
  const seeds: ScanSeed[] = [
    demoSeed({ name: "Demo lab — PR #482 check", started: now - 4_000, durationMs: 32_000 }),
    demoSeed({ name: "Kitten Lab MCP servers (agent tools)", started: now - 48 * MIN, durationMs: 33_800, attackCases: 42, mcpEndpoints: ["/mcp", "/mcp-secure"], mcpOnly: true }),
    demoSeed({ name: "Demo lab — full scan", started: now - 2 * HOUR - 13 * MIN, durationMs: 94_300, mcpEndpoints: ["/mcp", "/mcp-secure"] }),
    paymentsFailedSeed(now - 5 * HOUR - 41 * MIN),
    petstoreSeed(now - 9 * HOUR - 2 * MIN),
    inventorySeed(now - 26 * HOUR - 17 * MIN),
    demoSeed({
      name: "Demo lab — baseline (low intensity)",
      started: now - 30 * HOUR - 4 * MIN,
      durationMs: 41_800,
      attackCases: 148,
      profiles: ["sql-injection", "xss-reflected", "auth-missing", "path-traversal", "bola"],
    }),
    usersServiceSeed(now - 3 * 24 * HOUR - 2 * HOUR),
  ];
  return seeds.map((s) => materialize(s, scheduler));
}
