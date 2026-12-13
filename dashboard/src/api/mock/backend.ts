/**
 * In-browser mock of the `chaos-kitten serve` REST API (PLAN.md contract).
 *
 * Powers `npm run dev:mock`, the static public demo (`npm run build:demo`),
 * screenshots and component tests. It speaks real HTTP semantics through a
 * `fetch`-compatible function (status codes, error envelopes, headers) and
 * real SSE wire format through `MockEventSource`, so the production client
 * code paths are exercised unchanged.
 */
import { createSseParser, formatSseEvent, type EventSourceLike, type SseParser } from "../sse";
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
import { isTerminalStatus } from "../types";
import { maxSeverity } from "./builders";
import { DEMO_TARGET, DEMO_TITLE, demoSpecPreview } from "./demoLab";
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

function matchesQuery(f: Finding, q: string): boolean {
  const hay = [f.title, f.endpoint, f.rule_id, f.parameter, f.category, f.description, ...f.cwe].join(" ").toLowerCase();
  return hay.includes(q.toLowerCase());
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
    max_response_bytes: 2_097_152,
    follow_redirects: false,
    max_redirects: 5,
    verify_tls: true,
    proxy: null,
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

export function previewSpec(content: string): SpecPreview {
  const text = content.trim();
  if (text.startsWith("{")) {
    let doc: unknown;
    try {
      doc = JSON.parse(text);
    } catch (e) {
      throw new HttpError(400, "bad_request", `The spec looks like JSON but does not parse: ${(e as Error).message}`);
    }
    const obj = doc as Record<string, unknown>;
    if ("openapi" in obj || "swagger" in obj) return previewFromOpenApiJson(obj);
    const schema = (obj.info as { schema?: string } | undefined)?.schema ?? "";
    if (schema.includes("postman") || Array.isArray(obj.item)) return previewFromPostman(obj);
    throw new HttpError(400, "bad_request", "Unrecognised JSON document: expected an OpenAPI 2/3 spec or a Postman 2.1 collection.");
  }
  const yaml = previewFromYaml(text);
  if (yaml) return yaml;
  const gql = previewFromGraphql(text);
  if (gql) return gql;
  throw new HttpError(400, "bad_request", "Could not detect the spec format (expected OpenAPI 2/3 in JSON or YAML, Postman 2.1, or GraphQL SDL).");
}

// ------------------------------------------------------------- the backend

type StreamWriter = { write: (chunk: string) => void; end: () => void };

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
    const token = header?.startsWith("Bearer ") ? header.slice(7) : url.searchParams.get("token");
    if (token !== this.authToken) throw new HttpError(401, "unauthorized", "A valid API token is required (Authorization: Bearer <token>).");
  }

  private record(id: string): MockScanRecord {
    const record = this.scans.get(id);
    if (!record) throw new HttpError(404, "not_found", `Scan '${id}' not found`);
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
      const status = qp.get("status") ?? "";
      const q = (qp.get("q") ?? "").toLowerCase();
      const limit = Math.min(Number(qp.get("limit") ?? 50) || 50, 500);
      const offset = Number(qp.get("offset") ?? 0) || 0;
      const all = [...this.scans.values()]
        .map(summarize)
        .filter((s) => !status || s.status === status)
        .filter((s) => !q || [s.name, s.target, s.id, s.api_title].join(" ").toLowerCase().includes(q))
        .sort((a, b) => b.started_at.localeCompare(a.started_at));
      return json(200, { items: all.slice(offset, offset + limit), total: all.length });
    }
    if (method === "POST" && path === "/scans") return json(202, this.create(this.body(init) as ScanRequest));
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
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const severity = qp.get("severity");
      const confidence = qp.get("confidence");
      const category = qp.get("category");
      const q = qp.get("q");
      const items = record.result.findings.filter(
        (f) =>
          (!severity || f.severity === severity) &&
          (!confidence || f.confidence === confidence) &&
          (!category || f.category === category) &&
          (!q || matchesQuery(f, q)),
      );
      return json(200, { items, total: items.length });
    }
    if (method === "GET" && (m = /^\/scans\/([^/]+)\/findings\/([^/]+)$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const fid = decodeURIComponent(m[2] ?? "");
      const found = record.result.findings.find((f) => f.id === fid);
      if (!found) throw new HttpError(404, "not_found", `Finding '${fid}' not found`);
      return json(200, found);
    }
    if (method === "GET" && (m = /^\/scans\/([^/]+)\/report$/.exec(path))) {
      const record = this.record(decodeURIComponent(m[1] ?? ""));
      const format = (qp.get("format") ?? "html") as ReportFormat;
      if (!(format in REPORT_CONTENT_TYPES)) throw new HttpError(422, "validation_error", `Unknown report format '${format}'`);
      if (format === "pdf") {
        throw new HttpError(400, "bad_request", "PDF reports need the optional 'pdf' extra: pip install 'chaos-kitten[pdf]'");
      }
      const ext = { html: "html", json: "json", markdown: "md", sarif: "sarif", junit: "xml" }[format];
      const filename = `chaos-kitten-${record.result.id}.${ext}`;
      const disposition = qp.get("inline") === "1" && format === "html" ? "inline" : "attachment";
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

  private preview(body: { spec_content?: string; spec_url?: string; base_url?: string }): SpecPreview {
    if (body.spec_content?.trim()) return previewSpec(body.spec_content);
    if (body.spec_url?.trim()) {
      const preview = demoSpecPreview(body.base_url?.trim() ? body.base_url : DEMO_TARGET);
      if (!/localhost:5000|demo/i.test(body.spec_url)) {
        preview.warnings.push(`Demo mode does not fetch remote specs — showing the demo lab instead of ${body.spec_url}.`);
      }
      return preview;
    }
    throw new HttpError(422, "validation_error", "Provide spec_content or spec_url", [
      { loc: ["body", "spec_content"], msg: "Provide spec_content or spec_url", type: "value_error" },
    ]);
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
    if (!req.spec_url && !req.spec_content) {
      errors.push({ loc: ["body", "spec_url"], msg: "Provide spec_url or spec_content", type: "value_error" });
    }
    if (req.safety?.max_requests !== undefined && req.safety.max_requests < 1) {
      errors.push({ loc: ["body", "safety", "max_requests"], msg: "Input should be greater than or equal to 1", type: "greater_than_equal" });
    }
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
    });
    if (req.spec_url) seed.specSource = req.spec_url;
    else seed.specSource = "uploaded spec";
    seed.timeline.specLabel = seed.specSource;
    if (target.host !== new URL(DEMO_TARGET).host) seed.apiTitle = DEMO_TITLE + " (simulated)";
    const record = materialize(seed, this.scheduler);
    this.scans.set(record.result.id, record);
    return summarize(record);
  }

  // ---------------------------------------------------------------- SSE

  /** Open an event stream; returns an error status or an unsubscribe function. */
  openStream(rawUrl: string, lastEventId: string, writer: StreamWriter): { status: number } | { close: () => void } {
    const url = new URL(rawUrl, "http://mock.chaos-kitten.local");
    const m = /^\/api\/v1\/scans\/([^/]+)\/events$/.exec(url.pathname);
    if (!m) return { status: 404 };
    try {
      this.checkAuth({}, url);
    } catch {
      return { status: 401 };
    }
    const record = this.scans.get(decodeURIComponent(m[1] ?? ""));
    if (!record) return { status: 404 };
    const afterParam = url.searchParams.get("after");
    const after = Number(lastEventId !== "" ? lastEventId : (afterParam ?? 0)) || 0;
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
    writer.write(": connected to chaos-kitten event stream\nretry: 3000\n\n");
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

// ------------------------------------------------------- MockEventSource

/**
 * EventSource look-alike backed by `MockBackend.openStream`. Bytes go through
 * the real SSE parser, and it follows browser semantics: on stream end it
 * fires `error` with readyState CONNECTING and reconnects with Last-Event-ID.
 */
export class MockEventSource implements EventSourceLike {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;

  readyState = MockEventSource.CONNECTING;
  onopen: EventSourceLike["onopen"] = null;
  onerror: EventSourceLike["onerror"] = null;
  readonly url: string;

  private readonly listeners = new Map<string, Set<(ev: MessageEvent<string>) => void>>();
  private readonly backend: MockBackend;
  private parser: SseParser | null = null;
  private stream: { close: () => void } | null = null;
  private lastEventId = "";
  private retryMs = 3000;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(url: string, backend: MockBackend) {
    this.url = url;
    this.backend = backend;
    this.timer = setTimeout(() => {
      this.connect();
    }, 30);
  }

  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  close(): void {
    this.readyState = MockEventSource.CLOSED;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.stream?.close();
    this.stream = null;
  }

  private connect(): void {
    if (this.readyState === MockEventSource.CLOSED) return;
    this.parser = createSseParser((msg) => {
      if (this.readyState === MockEventSource.CLOSED) return;
      this.lastEventId = msg.id;
      if (msg.retry !== undefined) this.retryMs = msg.retry;
      const event = new MessageEvent<string>(msg.event, { data: msg.data, lastEventId: msg.id });
      for (const listener of this.listeners.get(msg.event) ?? []) listener(event);
    });
    const parser = this.parser;
    const result = this.backend.openStream(this.url, this.lastEventId, {
      write: (chunk) => {
        // Deliver asynchronously, like network chunks.
        queueMicrotask(() => {
          if (this.parser === parser) parser.push(chunk);
        });
      },
      end: () => {
        queueMicrotask(() => {
          if (this.parser !== parser || this.readyState === MockEventSource.CLOSED) return;
          parser.end();
          this.stream = null;
          this.readyState = MockEventSource.CONNECTING;
          this.onerror?.call(this, new Event("error"));
          this.timer = setTimeout(() => {
            this.connect();
          }, this.retryMs);
        });
      },
    });
    if ("status" in result) {
      this.readyState = MockEventSource.CLOSED;
      this.onerror?.call(this, new Event("error"));
      return;
    }
    this.stream = result;
    this.readyState = MockEventSource.OPEN;
    this.onopen?.call(this, new Event("open"));
  }
}

export interface MockApi {
  backend: MockBackend;
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  eventSourceFactory: (url: string) => EventSourceLike;
}

export function createMockApi(options: MockBackendOptions = {}): MockApi {
  const backend = new MockBackend(options);
  return {
    backend,
    fetch: backend.fetch,
    eventSourceFactory: (url) => new MockEventSource(url, backend),
  };
}
