/**
 * In-browser mock of the `chaos-kitten serve` REST API (PLAN.md contract,
 * kept in step with `chaos_kitten/server/routes.py`).
 *
 * Powers `npm run dev:mock`, the static public demo (`npm run build:demo`),
 * screenshots and component tests. It speaks real HTTP semantics through a
 * `fetch`-compatible function (status codes, error envelopes, headers) and
 * streams the real SSE wire format as a `ReadableStream` response body, so
 * the production client code paths (including the fetch()-based event
 * reader) are exercised unchanged.
 */
import { formatSseEvent } from "../sse";
import type {
  ConfigDefaults,
  Finding,
  ReportFormat,
  ScanRequest,
  ScanSummary,
  ServerInfo,
  SpecPreview,
  SpecPreviewEndpoint,
  SpecPreviewRequest,
} from "../types";
import { CONFIDENCES, isTerminalStatus, SCAN_STATUSES, SEVERITIES } from "../types";
import { mcpEndpointProblem } from "../../lib/scanForm";
import { mcpPreview } from "./agentic";
import { maxSeverity } from "./builders";
import { DEMO_TARGET, DEMO_TITLE, demoSpecPreview } from "./demoLab";
import { REPORT_EXTENSIONS } from "../client";
import { renderReport, REPORT_CONTENT_TYPES } from "./reports";
import { PROFILES, profileSummaries } from "./profiles";
import { DEFAULT_PROFILE_IDS, demoSeed, initialScans, materialize, scanIdFor } from "./scans";
import { cancelLive, type MockScanRecord, type Scheduler } from "./simulation";

export interface MockBackendOptions {
  /** Simulated network latency (ms). Default 0. */
  latencyMs?: number | (() => number);
  scheduler?: Scheduler;
  /** Seed the store with the demo scans (default true). */
  seed?: boolean;
  /** When set, every request must carry `Authorization: Bearer <token>`. */
  authToken?: string | null;
  info?: Partial<ServerInfo>;
  /** Duration of scans started from the New Scan form (ms). */
  newScanDurationMs?: number;
}

const realScheduler: Scheduler = {
  now: () => Date.now(),
  setTimeout: (fn, ms) => setTimeout(fn, ms),
  clearTimeout: (h) => {
    clearTimeout(h as ReturnType<typeof setTimeout>);
  },
};

class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

/** Comma-separated query values (`?severity=high,critical`), lower-cased like the server. */
function splitParam(value: string | null): string[] {
  return (value ?? "")
    .split(",")
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
}

function parseEnumParam(qp: URLSearchParams, name: string, valid: readonly string[]): Set<string> {
  const values = splitParam(qp.get(name));
  const bad = values.find((v) => !valid.includes(v));
  if (bad !== undefined) {
    const message = `unknown ${name} '${bad}' (choose from ${[...valid].sort().join(", ")})`;
    throw new HttpError(422, "validation_error", message, [{ loc: ["query", name], msg: message, type: "value_error" }]);
  }
  return new Set(values);
}

/** Hosts that mean "the demo lab" (it binds 127.0.0.1:5000; the docs say localhost:5000). */
function isDemoHost(url: string): boolean {
  try {
    const { hostname, port } = new URL(url);
    return port === "5000" && (hostname === "localhost" || hostname === "127.0.0.1");
  } catch {
    return false;
  }
}

function summarize(record: MockScanRecord): ScanSummary {
  const r = record.result;
  return {
    id: r.id,
    name: r.name,
    status: r.status,
    target: r.target,
    api_title: r.api_title,
    spec_source: r.spec_source,
    started_at: r.started_at,
    finished_at: r.finished_at,
    stats: structuredClone(r.stats),
    max_severity: maxSeverity(r.findings),
  };
}

/** Same fields as the server's `_finding_matches`. */
function matchesQuery(f: Finding, q: string): boolean {
  const hay = [f.title, f.endpoint, f.rule_id, f.parameter, f.category, f.description, f.profile_id, ...f.cwe, ...f.owasp]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q.trim().toLowerCase());
}

const CONFIG_DEFAULTS: ConfigDefaults = {
  scan: {
    profiles: [],
    exclude_profiles: [],
    profile_dirs: [],
    intensity: "medium",
    include_endpoints: [],
    exclude_endpoints: [],
    passive_checks: true,
    auth_checks: true,
    bola_checks: true,
    mass_assignment_checks: true,
    cors_checks: true,
    fuzz: false,
    fuzz_level: 3,
    stateful: false,
    race: false,
    goal: null,
    interactive: false,
  },
  safety: {
    allowed_domains: [],
    destructive_mode: false,
    max_requests: 10_000,
    max_duration: null,
    exclude_paths: [],
    dry_run: false,
  },
  executor: {
    max_concurrency: 5,
    per_host_concurrency: 5,
    rate_limit: 10,
    burst: 10,
    timeout: { connect: 5, read: 30, total: 60 },
    retry: { max_retries: 3, base_backoff: 0.5, max_backoff: 30, max_retry_after: 120, jitter: true },
    max_response_bytes: 2_097_152,
    follow_redirects: false,
    max_redirects: 5,
    verify_tls: true,
    ca_bundle: null,
    proxy: null,
    http2: false,
    user_agent: null,
  },
  llm: {
    provider: "auto",
    model: null,
    base_url: null,
    temperature: 0.2,
    timeout: 60,
    max_calls: 50,
    augment_planning: true,
    triage_findings: true,
  },
};

// ------------------------------------------------------------ spec preview

function previewFromOpenApiJson(doc: Record<string, unknown>): SpecPreview {
  const info = (doc.info ?? {}) as { title?: string; version?: string };
  const paths = (doc.paths ?? {}) as Record<string, Record<string, unknown>>;
  const globalSecurity = Array.isArray(doc.security) && doc.security.length > 0;
  const endpoints: SpecPreviewEndpoint[] = [];
  const methods = ["get", "put", "post", "delete", "options", "head", "patch", "trace"];
  for (const [path, item] of Object.entries(paths)) {
    const shared = Array.isArray(item.parameters) ? (item.parameters as Record<string, unknown>[]) : [];
    for (const m of methods) {
      const op = item[m] as Record<string, unknown> | undefined;
      if (!op) continue;
      const own = Array.isArray(op.parameters) ? (op.parameters as Record<string, unknown>[]) : [];
      const params = [...shared, ...own]
        .filter((p) => typeof p.name === "string" && typeof p.in === "string")
        .map((p) => ({
          name: String(p.name),
          location: (p.in === "formData" ? "body" : p.in) as "path" | "query" | "header" | "cookie" | "body",
          required: Boolean(p.required),
        }));
      const security = op.security;
      const requiresAuth = Array.isArray(security) ? security.length > 0 && security.every((s) => Object.keys(s as object).length > 0) : globalSecurity;
      endpoints.push({
        key: `${m.toUpperCase()} ${path}`,
        method: m.toUpperCase(),
        path,
        summary: typeof op.summary === "string" ? op.summary : null,
        requires_auth: requiresAuth,
        parameters: params,
      });
    }
  }
  const version = typeof doc.openapi === "string" ? doc.openapi : "2.0";
  const servers = Array.isArray(doc.servers) ? (doc.servers as { url?: string }[]).map((s) => s.url ?? "").filter(Boolean) : [];
  return {
    title: info.title ?? null,
    version: info.version ?? null,
    spec_format: version.startsWith("3.1") ? "openapi-3.1" : version.startsWith("3") ? "openapi-3.0" : "openapi-2.0",
    servers,
    endpoints,
    warnings: endpoints.length === 0 ? ["The spec declares no operations under `paths`."] : [],
  };
}

function previewFromYaml(text: string): SpecPreview | null {
  if (!/^\s*(openapi|swagger)\s*:/m.test(text)) return null;
  const title = /^\s+title:\s*["']?(.+?)["']?\s*$/m.exec(text)?.[1] ?? null;
  const version = /^\s+version:\s*["']?(.+?)["']?\s*$/m.exec(text)?.[1] ?? null;
  const oas = /^\s*openapi\s*:\s*["']?([\d.]+)/m.exec(text)?.[1] ?? "2.0";
  const endpoints: SpecPreviewEndpoint[] = [];
  let inPaths = false;
  let current: string | null = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^paths\s*:/.test(line)) {
      inPaths = true;
      continue;
    }
    if (inPaths && /^\S/.test(line)) inPaths = false;
    if (!inPaths) continue;
    const pathMatch = /^ {2}(['"]?)(\/[^'":]*)\1\s*:\s*$/.exec(line);
    if (pathMatch?.[2]) {
      current = pathMatch[2];
      continue;
    }
    const methodMatch = /^ {4}(get|put|post|delete|options|head|patch|trace)\s*:/.exec(line);
    if (methodMatch?.[1] && current) {
      const method = methodMatch[1].toUpperCase();
      endpoints.push({ key: `${method} ${current}`, method, path: current, summary: null, requires_auth: false, parameters: [] });
    }
  }
  return {
    title,
    version,
    spec_format: oas.startsWith("3.1") ? "openapi-3.1" : oas.startsWith("3") ? "openapi-3.0" : "openapi-2.0",
    servers: [],
    endpoints,
    warnings: ["Demo mode reads YAML specs superficially: parameters and security are not shown here (the real server parses them fully)."],
  };
}

function previewFromPostman(doc: Record<string, unknown>): SpecPreview {
  const info = (doc.info ?? {}) as { name?: string };
  const endpoints: SpecPreviewEndpoint[] = [];
  const walk = (items: unknown[]) => {
    for (const item of items as Record<string, unknown>[]) {
      if (Array.isArray(item.item)) walk(item.item as unknown[]);
      const req = item.request as { method?: string; url?: string | { raw?: string; path?: string[] } } | undefined;
      if (!req) continue;
      const method = (req.method ?? "GET").toUpperCase();
      let path = "/";
      if (typeof req.url === "string") path = req.url.replace(/^\{\{[^}]+\}\}|^https?:\/\/[^/]+/, "") || "/";
      else if (req.url?.path) path = "/" + req.url.path.join("/");
      endpoints.push({ key: `${method} ${path}`, method, path, summary: typeof item.name === "string" ? item.name : null, requires_auth: false, parameters: [] });
    }
  };
  walk(Array.isArray(doc.item) ? (doc.item as unknown[]) : []);
  return { title: info.name ?? null, version: null, spec_format: "postman-2.1", servers: [], endpoints, warnings: [] };
}

function previewFromGraphql(sdl: string): SpecPreview | null {
  const endpoints: SpecPreviewEndpoint[] = [];
  for (const kind of ["Query", "Mutation"] as const) {
    const block = new RegExp(`type\\s+${kind}\\s*\\{([^}]*)\\}`, "m").exec(sdl)?.[1];
    if (!block) continue;
    for (const m of block.matchAll(/^\s*(\w+)\s*(\(([^)]*)\))?\s*:/gm)) {
      const field = m[1] ?? "";
      const args = (m[3] ?? "").split(/[,\n]/).map((a) => a.trim()).filter(Boolean);
      endpoints.push({
        key: `POST /graphql ${kind.toLowerCase()} ${field}`,
        method: "POST",
        path: "/graphql",
        summary: `${kind.toLowerCase()} ${field}`,
        requires_auth: false,
        parameters: args.map((a) => ({ name: a.split(":")[0]?.trim() ?? a, location: "body" as const, required: a.includes("!") })),
      });
    }
  }
  if (endpoints.length === 0) return null;
  return { title: "GraphQL API", version: null, spec_format: "graphql", servers: [], endpoints, warnings: [] };
}

/** A 422 on one request field, shaped like the server's `validation_error()`. */
function fieldError(loc: string[], message: string): HttpError {
  return new HttpError(422, "validation_error", message, [{ loc, msg: message, type: "value_error" }]);
}

export function previewSpec(content: string, field = "spec_content"): SpecPreview {
  const text = content.trim();
  const loc = ["body", field];
  if (text.startsWith("{")) {
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch (e) {
      throw fieldError(loc, `the spec looks like JSON but does not parse: ${(e as Error).message}`);
    }
    const obj = doc as Record<string, unknown>;
    if ("openapi" in obj || "swagger" in obj) return previewFromOpenApiJson(obj);
    const schema = (obj.info as { schema?: string } | undefined)?.schema ?? "";
    if (schema.includes("postman") || Array.isArray(obj.item)) return previewFromPostman(obj);
    throw fieldError(loc, "unrecognised JSON document: expected an OpenAPI 2/3 spec or a Postman 2.1 collection");
  }
  const yaml = previewFromYaml(text);
  if (yaml) return yaml;
  const gql = previewFromGraphql(text);
  if (gql) return gql;
  throw fieldError(loc, "could not detect the spec format (expected OpenAPI 2/3 in JSON or YAML, Postman 2.1, or GraphQL SDL)");
}

// ------------------------------------------------------------- the backend

type StreamWriter = { write: (chunk: string) => void; end: () => void };

/** Same rule as the server's guard: only the event stream accepts the (deprecated) `?token=`. */
const EVENTS_PATH = /^\/api\/v1\/scans\/[^/]+\/events$/;

export class MockBackend {
  readonly scans = new Map<string, MockScanRecord>();
  private readonly scheduler: Scheduler;
  private readonly latency: () => number;
  private readonly authToken: string | null;
  private readonly infoOverrides: Partial<ServerInfo>;
  private readonly newScanDurationMs: number;
  private createdCount = 0;

  constructor(options: MockBackendOptions = {}) {
    this.scheduler = options.scheduler ?? realScheduler;
    const latency = options.latencyMs ?? 0;
    this.latency = typeof latency === "function" ? latency : () => latency;
    this.authToken = options.authToken ?? null;
    this.infoOverrides = options.info ?? {};
    this.newScanDurationMs = options.newScanDurationMs ?? 30_000;
    if (options.seed !== false) {
      for (const record of initialScans(this.scheduler)) this.scans.set(record.result.id, record);
    }
  }

  // -------------------------------------------------------------- fetch

  readonly fetch = async (input: string, init: RequestInit = {}): Promise<Response> => {
    const delay = this.latency();
    if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    if (init.signal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
    try {
      const url = new URL(input, "http://mock.chaos-kitten.local");
      if ((init.method ?? "GET").toUpperCase() === "GET" && EVENTS_PATH.test(url.pathname)) {
        return this.eventsResponse(url, init);
      }
      return this.route(input, init);
    } catch (error) {
      if (error instanceof HttpError) {
        return json(error.status, {
          error: { code: error.code, message: error.message, ...(error.details !== undefined ? { details: error.details } : {}) },
        });
      }
      return json(500, { error: { code: "internal", message: (error as Error).message } });
    }
  };

  private checkAuth(init: RequestInit, url: URL): void {
    if (!this.authToken) return;
    const headers = new Headers(init.headers);
    const header = headers.get("Authorization");
    let token = header?.startsWith("Bearer ") ? header.slice(7).trim() : null;
    if (token === null && EVENTS_PATH.test(url.pathname)) token = url.searchParams.get("token");
    if (token !== this.authToken) throw new HttpError(401, "unauthorized", "A valid API token is required (Authorization: Bearer <token>).");
  }

  private record(id: string): MockScanRecord {
    const record = this.scans.get(id);
    if (!record) throw new HttpError(404, "not_found", `No scan with id '${id}'.`);
    return record;
  }

  private body(init: RequestInit): unknown {
    if (typeof init.body !== "string") throw new HttpError(400, "bad_request", "Expected a JSON body");
    try {
      return JSON.parse(init.body) as unknown;
    } catch {
      throw new HttpError(400, "bad_request", "Malformed JSON body");
    }
  }

  private route(input: string, init: RequestInit): Response {
    const url = new URL(input, "http://mock.chaos-kitten.local");
    const method = (init.method ?? "GET").toUpperCase();
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const qp = url.searchParams;
    if (!url.pathname.startsWith("/api/v1/")) throw new HttpError(404, "not_found", "Not an API route");
    if (path !== "/health") this.checkAuth(init, url);

    let m: RegExpExecArray | null;
    if (method === "GET" && path === "/health") return json(200, { status: "ok", version: "1.0.0" });
    if (method === "GET" && path === "/info") return json(200, this.info());
    if (method === "GET" && path === "/config/defaults") return json(200, CONFIG_DEFAULTS);
    if (method === "GET" && path === "/profiles") return json(200, profileSummaries());
    if (method === "GET" && (m = /^\/profiles\/([^/]+)$/.exec(path))) {
      const id = decodeURIComponent(m[1] ?? "");
      const profile = PROFILES.find((p) => p.id === id);
      if (!profile) throw new HttpError(404, "not_found", `Profile '${id}' not found`);
      return json(200, profile);
    }
    if (method === "POST" && path === "/specs/preview") return json(200, this.preview(this.body(init) as SpecPreviewRequest));
    if (method === "GET" && path === "/scans") {
      const statuses = parseEnumParam(qp, "status", SCAN_STATUSES);
      const q = (qp.get("q") ?? "").trim().toLowerCase();
      const limit = Math.min(Number(qp.get("limit") ?? 50) || 50, 500);
      const offset = Number(qp.get("offset") ?? 0) || 0;
      const all = [...this.scans.values()]
        .map(summarize)
        .filter((s) => statuses.size === 0 || statuses.has(s.status))
        .filter((s) => !q || [s.id, s.name, s.target, s.api_title, s.spec_source].filter(Boolean).join(" ").toLowerCase().includes(q))
        .sort((a, b) => b.started_at.localeCompare(a.started_at));
      return json(200, { items: all.slice(offset, offset + limit), total: all.length });
    }
    if (method === "POST" && path === "/scans") {
      const summary = this.create(this.body(init) as ScanRequest);
      return json(202, summary, { Location: `/api/v1/scans/${summary.id}` });
    }
    if ((m = /^\/scans\/([^/]+)$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      if (method === "GET") return json(200, record.result);
      if (method === "DELETE") {
        if (!isTerminalStatus(record.result.status)) cancelLive(record, this.scheduler);
        this.scans.delete(record.result.id);
        return new Response(null, { status: 204 });
      }
    }
    if (method === "POST" && (m = /^\/scans\/([^/]+)\/cancel$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      if (isTerminalStatus(record.result.status)) {
        throw new HttpError(409, "conflict", `Scan is already ${record.result.status}`);
      }
      cancelLive(record, this.scheduler);
      return json(202, summarize(record));
    }
    if (method === "GET" && (m = /^\/scans\/([^/]+)\/findings$/.exec(path))) {
      const severities = parseEnumParam(qp, "severity", SEVERITIES);
      const confidences = parseEnumParam(qp, "confidence", CONFIDENCES);
      const categories = new Set(splitParam(qp.get("category")));
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const q = qp.get("q")?.trim();
      const items = record.result.findings.filter(
        (f) =>
          (severities.size === 0 || severities.has(f.severity)) &&
          (confidences.size === 0 || confidences.has(f.confidence)) &&
          (categories.size === 0 || categories.has(f.category.toLowerCase())) &&
          (!q || matchesQuery(f, q)),
      );
      return json(200, { items, total: items.length });
    }
    if (method === "GET" && (m = /^\/scans\/([^/]+)\/findings\/([^/]+)$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const fid = decodeURIComponent(m[2] ?? "");
      const found = record.result.findings.find((f) => f.id === fid);
      if (!found) throw new HttpError(404, "not_found", `No finding '${fid}' in scan ${record.result.id}.`);
      return json(200, found);
    }
    if (method === "GET" && (m = /^\/scans\/([^/]+)\/report$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const format = (qp.get("format") ?? "html").toLowerCase() as ReportFormat;
      if (!(format in REPORT_CONTENT_TYPES)) throw fieldError(["query", "format"], `Unknown report format '${format}'.`);
      if (format === "pdf") {
        throw new HttpError(400, "bad_request", "PDF reports need the optional 'pdf' extra. pip install 'chaos-kitten[pdf]'", {
          hint: "pip install 'chaos-kitten[pdf]'",
          extra: "pdf",
        });
      }
      const filename = `chaos-kitten-${record.result.id}${REPORT_EXTENSIONS[format]}`;
      const inline = ["1", "true", "yes", "on"].includes((qp.get("inline") ?? "").toLowerCase());
      const disposition = inline && format === "html" ? "inline" : "attachment";
      return new Response(renderReport(record.result, format), {
        status: 200,
        headers: {
          "Content-Type": REPORT_CONTENT_TYPES[format],
          "Content-Disposition": `${disposition}; filename="${filename}"`,
        },
      });
    }
    throw new HttpError(404, "not_found", `No route for ${method} ${url.pathname}`);
  }

  info(): ServerInfo {
    return {
      version: "1.0.0",
      data_dir: "~/.local/share/chaos-kitten",
      auth_required: this.authToken !== null,
      llm: {
        available: false,
        provider: null,
        model: null,
        reason: "No LLM API key found. Install `chaos-kitten[ai]` and set ANTHROPIC_API_KEY or OPENAI_API_KEY, or run Ollama locally.",
      },
      extras: { pdf: false, mfa: true, browser: false },
      profiles: PROFILES.length,
      ...this.infoOverrides,
    };
  }

  /** Like the server: validate MCP endpoints as a scan does, then list the demo lab's tools. */
  private checkMcp(endpoints: readonly string[] | undefined): string[] {
    const list = endpoints ?? [];
    for (const [i, value] of list.entries()) {
      const problem = mcpEndpointProblem(value);
      if (problem) throw fieldError(["body", "mcp_endpoints", String(i)], `Value error, MCP endpoint '${value}': ${problem}`);
    }
    if (list.length > 20) throw fieldError(["body", "mcp_endpoints"], "List should have at most 20 items after validation");
    return [...new Set(list.map((v) => v.trim()))];
  }

  private preview(body: SpecPreviewRequest): SpecPreview {
    const mcp = this.checkMcp(body.mcp_endpoints);
    if (mcp.length && !body.base_url?.trim()) {
      throw fieldError(["body", "base_url"], "Give base_url (the target) to list the tools of MCP endpoints.");
    }
    if (!mcp.length) return this.previewSpecOnly(body);
    const base = (body.base_url ?? "").trim().replace(/\/+$/, "");
    const listed = mcpPreview(
      mcp.map((e) => (e.startsWith("/") ? e : new URL(e).pathname)),
      { authenticated: Boolean(body.auth?.identities.default) },
    );
    if (!isDemoHost(base)) listed.warnings.unshift(`Demo mode simulates the demo lab's MCP servers on ${base}.`);
    if (!body.spec_content?.trim() && !body.spec_url?.trim()) {
      // MCP-only, as the engine: no spec is looked for when MCP endpoints are given alone.
      if (listed.failures.length >= mcp.length) {
        const auth = listed.warnings.some((w) => w.includes("401"));
        throw fieldError(
          ["body", "mcp_endpoints"],
          `no MCP endpoint could be listed: ${listed.warnings[listed.warnings.length - 1] ?? "no answer"} (${auth ? "Add credentials for the default identity (Authentication)." : "Check the MCP paths: Streamable HTTP endpoints such as /mcp."})`,
        );
      }
      return {
        title: "Vulnerable Kitten Lab",
        version: null,
        spec_format: "mcp",
        servers: listed.servers,
        endpoints: listed.endpoints,
        warnings: listed.warnings,
        source: null,
      };
    }
    const spec = this.previewSpecOnly(body);
    return { ...spec, endpoints: [...spec.endpoints, ...listed.endpoints], warnings: [...spec.warnings, ...listed.warnings] };
  }

  private previewSpecOnly(body: SpecPreviewRequest): SpecPreview {
    if (body.spec_content?.trim()) return { ...previewSpec(body.spec_content), source: null };
    const base = body.base_url?.trim() ? body.base_url.trim() : null;
    if (body.spec_url?.trim()) {
      const url = body.spec_url.trim();
      const preview = demoSpecPreview(base ?? DEMO_TARGET);
      if (!isDemoHost(url) && !/demo/i.test(url)) {
        preview.warnings.push(`Demo mode does not fetch remote specs — showing the demo lab instead of ${url}.`);
      }
      return { ...preview, source: url };
    }
    if (base) {
      // Like the server: look for the spec at the target's well-known locations.
      if (isDemoHost(base)) return { ...demoSpecPreview(base), source: `${base.replace(/\/+$/, "")}/openapi.yaml` };
      throw fieldError(
        ["body", "base_url"],
        `no API specification found on ${base} (tried /openapi.json, /openapi.yaml, /swagger.json, /v3/api-docs, /swagger/v1/swagger.json, /api-docs, /api/openapi.json, /.well-known/openapi.json) (Enter the spec URL, or upload or paste the spec.)`,
      );
    }
    throw fieldError(["body", "spec_content"], "Provide spec_content or spec_url (or base_url to look for a spec there).");
  }

  private create(req: ScanRequest): ScanSummary {
    const errors: { loc: string[]; msg: string; type: string }[] = [];
    let target: URL | null = null;
    try {
      target = new URL(req.target);
      if (target.protocol !== "http:" && target.protocol !== "https:") throw new Error("scheme");
    } catch {
      errors.push({ loc: ["body", "target"], msg: "target must be an absolute http(s) URL", type: "value_error" });
    }
    if (req.spec_url && req.spec_content) {
      errors.push({ loc: ["body"], msg: "Value error, give either spec_url or spec_content, not both", type: "value_error" });
    }
    if (req.safety?.max_requests !== undefined && req.safety.max_requests < 1) {
      errors.push({ loc: ["body", "safety", "max_requests"], msg: "Input should be greater than or equal to 1", type: "greater_than_equal" });
    }
    const mcp = this.checkMcp(req.mcp_endpoints);
    if (errors.length > 0 || !target) {
      throw new HttpError(422, "validation_error", errors[0]?.msg ?? "Invalid scan request", errors);
    }
    const now = this.scheduler.now();
    const exclude = new Set(req.exclude_profiles ?? []);
    const profiles = (req.profiles && req.profiles.length > 0 ? req.profiles : DEFAULT_PROFILE_IDS).filter((p) => !exclude.has(p));
    const base = req.target.replace(/\/+$/, "");
    this.createdCount += 1;
    const seed = demoSeed({
      id: scanIdFor(now, `new-${this.createdCount}-${base}`),
      name: req.name?.trim() ? req.name.trim() : `Scan of ${target.host}`,
      started: now,
      durationMs: this.newScanDurationMs,
      profiles,
      target: base,
      dryRun: req.safety?.dry_run === true,
      passive: req.scan?.passive_checks !== false,
      attackCases: Math.max(24, Math.round(profiles.length * 20.25)),
      mcpEndpoints: mcp.map((e) => (e.startsWith("/") ? e : new URL(e).pathname)),
      mcpOnly: !req.spec_url && !req.spec_content,
      authenticated: Boolean(req.auth?.identities.default),
      destructive: req.safety?.destructive_mode === true,
    });
    // Without a spec, the engine probes well-known locations (the lab serves /openapi.yaml),
    // unless MCP endpoints are given: then it scans the MCP servers alone.
    if (mcp.length && !req.spec_url && !req.spec_content) seed.specSource = `mcp:${mcp.join(",")}`;
    else if (req.spec_url) seed.specSource = req.spec_url;
    else if (req.spec_content) {
      // The server stores an uploaded spec in the scan's run directory.
      const ext = req.spec_content.trimStart().startsWith("{") ? "json" : "yaml";
      seed.specSource = `${this.info().data_dir}/scans/${seed.id}/spec.${ext}`;
    }
    else seed.specSource = `${base}/openapi.yaml`;
    seed.timeline.specLabel = seed.specSource;
    if (target.host !== new URL(DEMO_TARGET).host) seed.apiTitle = DEMO_TITLE + " (simulated)";
    const record = materialize(seed, this.scheduler);
    this.scans.set(record.result.id, record);
    return summarize(record);
  }

  // ---------------------------------------------------------------- SSE

  /**
   * `GET /scans/{id}/events` as a streaming `Response`, like the server:
   * `204` when the scan is over and nothing is left after the cursor
   * (`Last-Event-ID` header, else `?after=`), otherwise a `text/event-stream`
   * body that replays history, follows live events and ends after
   * `scan.finished`. Aborting the request (`init.signal`) unsubscribes.
   */
  private eventsResponse(url: URL, init: RequestInit): Response {
    this.checkAuth(init, url);
    const m = /^\/api\/v1\/scans\/([^/]+)\/events$/.exec(url.pathname);
    const record = this.record(decodeURIComponent(m?.[1] ?? ""));
    const lastEventId = new Headers(init.headers).get("Last-Event-ID") ?? "";
    const after = Number(/^\d+$/.test(lastEventId) ? lastEventId : (url.searchParams.get("after") ?? 0)) || 0;
    const finished = isTerminalStatus(record.result.status) && !record.live;
    if (finished && !record.events.some((e) => e.seq > after)) return new Response(null, { status: 204 });

    const encoder = new TextEncoder();
    let subscription: { close: () => void } | null = null;
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => {
        let open = true;
        const stop = (error?: unknown) => {
          if (!open) return;
          open = false;
          subscription?.close();
          try {
            if (error === undefined) controller.close();
            else controller.error(error);
          } catch {
            /* already closed */
          }
        };
        subscription = this.openStream(record, after, {
          write: (chunk) => {
            if (open) controller.enqueue(encoder.encode(chunk));
          },
          end: () => {
            stop();
          },
        });
        init.signal?.addEventListener("abort", () => {
          stop(new DOMException("The operation was aborted.", "AbortError"));
        });
      },
      cancel: () => {
        subscription?.close();
      },
    });
    return new Response(body, {
      status: 200,
      headers: { "Content-Type": "text/event-stream; charset=utf-8", "Cache-Control": "no-cache, no-store, no-transform" },
    });
  }

  /** Replay `record`'s events after `after`, then follow it live; returns an unsubscribe handle. */
  openStream(record: MockScanRecord, after: number, writer: StreamWriter): { close: () => void } {
    let closed = false;
    const listener = (event: (typeof record.events)[number]) => {
      if (closed) return;
      writer.write(formatSseEvent(event));
      if (event.type === "scan.finished") close(true);
    };
    const close = (end: boolean) => {
      if (closed) return;
      closed = true;
      record.listeners.delete(listener);
      if (end) writer.end();
    };
    writer.write(": connected to the chaos-kitten event stream\nretry: 3000\n\n");
    for (const event of record.events) {
      if (event.seq > after) writer.write(formatSseEvent(event));
    }
    if (isTerminalStatus(record.result.status) && !record.live) {
      close(true);
    } else {
      record.listeners.add(listener);
    }
    return {
      close: () => {
        close(false);
      },
    };
  }
}

export interface MockApi {
  backend: MockBackend;
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
}

export function createMockApi(options: MockBackendOptions = {}): MockApi {
  const backend = new MockBackend(options);
  return { backend, fetch: backend.fetch };
}
