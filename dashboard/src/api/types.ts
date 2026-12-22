/**
 * TypeScript mirror of the Python contracts in `chaos_kitten/models/*.py` and
 * `chaos_kitten/config/schema.py`, as serialized by pydantic
 * `model_dump(mode="json")` (datetimes → ISO-8601 strings, enums → strings,
 * tuples → 2-element arrays) plus the server REST envelopes from PLAN.md
 * ("Server REST API contract").
 *
 * Keep field names identical to the Python models. Fields the server always
 * emits are required here; anything optional/nullable on the Python side is
 * `T | null` (pydantic emits `null`, it never omits keys).
 */

// ---------------------------------------------------------------- common.py

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ["certain", "firm", "tentative"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const PARAM_LOCATIONS = ["path", "query", "header", "cookie", "body"] as const;
export type ParamLocation = (typeof PARAM_LOCATIONS)[number];

/** A list of `(name, value)` pairs — pydantic serializes tuples as arrays. */
export type HeaderList = [string, string][];

// ------------------------------------------------------------------ http.py

export interface JsonBody {
  kind: "json";
  value: unknown;
}
export interface FormBody {
  kind: "form";
  fields: HeaderList;
}
export interface FilePart {
  field: string;
  filename: string;
  content: string;
  content_type: string;
}
export interface MultipartBody {
  kind: "multipart";
  fields: HeaderList;
  files: FilePart[];
}
export interface RawBody {
  kind: "raw";
  content: string;
  content_type: string;
}
export interface GraphQLBody {
  kind: "graphql";
  query: string;
  variables: Record<string, unknown> | null;
  operation_name: string | null;
}
export type Body = JsonBody | FormBody | MultipartBody | RawBody | GraphQLBody;

export interface RequestSpec {
  method: string;
  path: string;
  path_params: Record<string, string>;
  query: HeaderList;
  headers: Record<string, string>;
  cookies: Record<string, string>;
  body: Body | null;
  identity: string | null;
  follow_redirects: boolean | null;
  retry: boolean;
  timeout: number | null;
  destructive: boolean;
  tags: Record<string, string>;
}

export type ErrorKind =
  | "none"
  | "timeout"
  | "connect"
  | "tls"
  | "protocol"
  | "proxy"
  | "too_many_redirects"
  | "rate_limited"
  | "scope_blocked"
  | "safety_blocked"
  | "budget_exhausted"
  | "invalid_request"
  | "dry_run"
  | "cancelled";

export interface RequestRecord {
  method: string;
  url: string;
  headers: HeaderList;
  body: string;
  body_truncated: boolean;
}

export interface ResponseRecord {
  status: number;
  reason: string;
  http_version: string;
  headers: HeaderList;
  body: string;
  body_truncated: boolean;
  body_size: number;
  final_url: string;
  redirect_chain: string[];
  elapsed_ms: number;
}

export interface Exchange {
  id: string;
  spec: RequestSpec;
  request: RequestRecord | null;
  response: ResponseRecord | null;
  error_kind: ErrorKind;
  error: string | null;
  attempts: number;
  started_at: string;
  wall_ms: number;
}

// --------------------------------------------------------------- finding.py

export interface Evidence {
  summary: string;
  matched: string[];
  exchanges: Exchange[];
  baseline: Exchange | null;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  method: string | null;
  path: string | null;
  parameter: string | null;
  location: ParamLocation | null;
  payload: string | null;
  /** File and line; only findings of `chaos-kitten audit` have one. */
  source?: { file: string; line: number } | null;
  evidence: Evidence;
  remediation: string;
  references: string[];
  cwe: string[];
  owasp: string[];
  profile_id: string | null;
  poc: string | null;
  tags: string[];
  detected_at: string;
  /** Known and accepted for now: it does not fail a build. */
  accepted?: { reason: string; until: string | null } | null;
  /** Computed field: `"GET /users/{id}"` (or the bare path). */
  endpoint: string | null;
}

// ------------------------------------------------------------------ scan.py

export const SCAN_STATUSES = [
  "pending",
  "running",
  "completed",
  "incomplete",
  "failed",
  "cancelled",
] as const;
export type ScanStatus = (typeof SCAN_STATUSES)[number];

export function isTerminalStatus(status: ScanStatus): boolean {
  return status !== "pending" && status !== "running";
}

/**
 * Which MCP server (and tool) an endpoint is (`chaos_kitten/server/schemas.py::McpRef`).
 * `kind: "server"` is the MCP endpoint itself (`POST /mcp`, the anchor of
 * endpoint-wide checks); `kind: "tool"` is one tool (`POST /mcp#tool.<name>`).
 */
export interface McpRef {
  /** The MCP endpoint as configured: `/mcp` or an absolute in-scope URL. */
  endpoint: string;
  kind: "server" | "tool";
  tool: string | null;
}

/** `chaos_kitten/models/scan.py::UntestedCheck`. */
export interface UntestedCheck {
  check: string;
  outcome: "not_tested" | "unclear";
  reason: string;
  blocking: boolean;
}

/** `chaos_kitten/server/schemas.py::CoverageEntry` (EndpointCoverage + `mcp`). */
export interface EndpointCoverage {
  key: string;
  method: string;
  path: string;
  requires_auth: boolean;
  requests: number;
  attack_cases: number;
  findings: number;
  skipped_reason: string | null;
  /** Notes from optional phases (fuzz / stateful / race); informational. */
  notes: string[];
  /** Checks that gave no answer here: "no finding" is not a pass. Missing in results of older versions. */
  untested?: UntestedCheck[];
  /**
   * Set by the server for MCP endpoints (`null` otherwise). Optional because
   * results written by older servers (and the run-store JSON) lack it.
   */
  mcp?: McpRef | null;
}

export interface ScanStats {
  endpoints: number;
  attack_cases: number;
  requests_sent: number;
  requests_blocked: number;
  requests_failed: number;
  findings: number;
  by_severity: Record<Severity, number>;
  duration_s: number;
}

/**
 * Why a `failed` scan could not run (`chaos_kitten/models/scan.py::FailureKind`).
 * `null` for every other status, and in results stored by older versions.
 */
export const FAILURE_KINDS = ["auth", "spec", "config", "target_unreachable", "no_endpoints", "internal"] as const;
export type FailureKind = (typeof FAILURE_KINDS)[number];

export interface ScanResult {
  id: string;
  name: string | null;
  kind?: "scan" | "audit";
  status: ScanStatus;
  target: string;
  spec_source: string | null;
  api_title: string | null;
  started_at: string;
  finished_at: string | null;
  tool_version: string;
  config_digest: string;
  profiles: string[];
  coverage: EndpointCoverage[];
  findings: Finding[];
  stats: ScanStats;
  errors: string[];
  warnings: string[];
  failure: FailureKind | null;
}

export const EVENT_TYPES = [
  "scan.started",
  "phase.started",
  "phase.progress",
  "phase.finished",
  "finding",
  "log",
  "scan.finished",
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

/** Known engine phases (the engine may add more; treat unknown ones gracefully). */
export type PhaseName =
  | "discovery"
  | "baseline"
  | "planning"
  | "active"
  | "fuzz"
  | "stateful"
  | "race"
  | "triage"
  | (string & {});

/**
 * Event payloads as the engine emits them (`chaos_kitten/engine/scanner.py`,
 * `engine/context.py`). Optional keys are only present on some events.
 */
export interface ScanStartedData {
  target: string;
  /** Always 0 at start: the count is known after discovery (`phase.finished`). */
  endpoints: number;
  profiles: number | string[];
  name?: string | null;
  spec?: string | null;
  dry_run?: boolean;
}
export interface PhaseStartedData {
  phase: PhaseName;
  /** Not sent by the engine today; tolerated for forward compatibility. */
  total?: number | null;
}
export interface PhaseProgressData {
  phase: PhaseName;
  done: number;
  total: number | null;
  requests?: number;
}
export interface PhaseFinishedData {
  phase: PhaseName;
  duration_s: number;
  error?: string | null;
  /** The phase was interrupted by a cancellation. */
  cancelled?: boolean;
  /** discovery: endpoints selected / skipped by the filters. */
  endpoints?: number;
  skipped?: number;
  /** planning: attack cases planned. */
  attack_cases?: number;
}
export type LogLevel = "debug" | "info" | "warning" | "error";
export interface LogData {
  level: LogLevel;
  message: string;
}
export interface ScanFinishedData {
  status: ScanStatus;
  stats: ScanStats;
  findings?: number;
  max_severity?: Severity | null;
  errors?: string[];
  /** Added by the server when a scan's log lacks a real `scan.finished`. */
  synthetic?: boolean;
}

interface EventDataMap {
  "scan.started": ScanStartedData;
  "phase.started": PhaseStartedData;
  "phase.progress": PhaseProgressData;
  "phase.finished": PhaseFinishedData;
  /**
   * The Finding as JSON *without* `evidence.exchanges` / `evidence.baseline`
   * on the wire; `parseScanEventData` fills them in as `[]` / `null`.
   */
  finding: Finding;
  log: LogData;
  "scan.finished": ScanFinishedData;
}

/** Discriminated union over `type`, mirroring `ScanEvent`. */
export type ScanEvent = {
  [K in EventType]: { seq: number; scan_id: string; type: K; ts: string; data: EventDataMap[K] };
}[EventType];

// ------------------------------------------------------------- profile.py

export const PROFILE_CATEGORIES = [
  "injection",
  "xss",
  "access-control",
  "authentication",
  "data-exposure",
  "misconfiguration",
  "business-logic",
  "ssrf",
  "file-handling",
  "cryptography",
  "resource-consumption",
  "other",
] as const;
export type ProfileCategory = (typeof PROFILE_CATEGORIES)[number];

export interface ProfileTargets {
  locations: ParamLocation[];
  fields: string[];
  json_types: string[];
  methods: string[];
  paths: string[];
  content_types: string[];
  requires_auth: boolean | null;
}

export interface ProfilePayload {
  value: unknown;
  destructive: boolean;
  description: string | null;
  expect: string | null;
}

export type MatcherType =
  | "status"
  | "word"
  | "regex"
  | "header"
  | "reflection"
  | "time"
  | "length_diff";

export interface Matcher {
  type: MatcherType;
  values: unknown[];
  part: "body" | "headers" | "all";
  condition: "or" | "and";
  negative: boolean;
  case_insensitive: boolean;
  baseline_absent: boolean;
  name: string | null;
  threshold_ms: number | null;
  ratio: number | null;
}

export interface AttackProfile {
  schema_version: 2;
  id: string;
  name: string;
  category: ProfileCategory;
  check: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  cwe: string[];
  owasp: string[];
  targets: ProfileTargets;
  payloads: ProfilePayload[];
  matchers: Matcher[];
  matchers_condition: "or" | "and";
  remediation: string;
  references: string[];
  tags: string[];
  default_enabled: boolean;
  experimental: boolean;
  options: Record<string, unknown>;
}

// --------------------------------------------------------- config/schema.py

export type Intensity = "low" | "medium" | "high";

export type IdentityType =
  | "none"
  | "bearer"
  | "basic"
  | "api_key"
  | "cookie"
  | "oauth2_client_credentials"
  | "login";

/** Write-side identity config (what the dashboard sends). */
export interface IdentityConfigInput {
  type: IdentityType;
  token?: string;
  username?: string;
  password?: string;
  name?: string;
  value?: string;
  location?: "header" | "query" | "cookie";
}

export interface TimeoutConfig {
  connect: number;
  read: number;
  total: number;
}

export interface RetryConfig {
  max_retries: number;
  base_backoff: number;
  max_backoff: number;
  max_retry_after: number;
  jitter: boolean;
}

export interface ExecutorConfig {
  max_concurrency: number;
  per_host_concurrency: number;
  rate_limit: number;
  burst: number;
  timeout: TimeoutConfig;
  retry: RetryConfig;
  max_response_bytes: number;
  follow_redirects: boolean;
  max_redirects: number;
  verify_tls: boolean;
  ca_bundle: string | null;
  proxy: string | null;
  http2: boolean;
  user_agent: string | null;
}

export interface SafetyConfig {
  allowed_domains: string[];
  destructive_mode: boolean;
  max_requests: number | null;
  max_duration: number | null;
  exclude_paths: string[];
  dry_run: boolean;
}

export interface ScanConfig {
  profiles: string[];
  exclude_profiles: string[];
  profile_dirs: string[];
  intensity: Intensity;
  include_endpoints: string[];
  exclude_endpoints: string[];
  passive_checks: boolean;
  auth_checks: boolean;
  bola_checks: boolean;
  mass_assignment_checks: boolean;
  cors_checks: boolean;
  fuzz: boolean;
  fuzz_level: number;
  stateful: boolean;
  race: boolean;
  goal: string | null;
  interactive: boolean;
}

export type LLMProvider = "none" | "auto" | "anthropic" | "openai" | "ollama";

export interface LLMConfig {
  provider: LLMProvider;
  model: string | null;
  base_url: string | null;
  temperature: number;
  timeout: number;
  max_calls: number;
  augment_planning: boolean;
  triage_findings: boolean;
}

export type ReportFormat = "html" | "json" | "markdown" | "sarif" | "junit" | "pdf";

/** `GET /api/v1/config/defaults`. */
export interface ConfigDefaults {
  scan: ScanConfig;
  safety: SafetyConfig;
  executor: ExecutorConfig;
  llm: LLMConfig;
}

// ------------------------------------------------------- server REST shapes

export interface HealthResponse {
  status: "ok";
  version: string;
}

export interface ServerInfo {
  version: string;
  data_dir: string;
  auth_required: boolean;
  llm: {
    available: boolean;
    provider: string | null;
    model: string | null;
    reason: string | null;
  };
  extras: { pdf: boolean; mfa: boolean; browser: boolean };
  profiles: number;
}

export interface Page<T> {
  items: T[];
  total: number;
}

export interface ScanSummary {
  id: string;
  name: string | null;
  status: ScanStatus;
  target: string;
  api_title: string | null;
  spec_source: string | null;
  started_at: string;
  finished_at: string | null;
  stats: ScanStats;
  max_severity: Severity | null;
}

export interface ScanListParams {
  status?: ScanStatus | "";
  q?: string;
  limit?: number;
  offset?: number;
}

export interface FindingListParams {
  severity?: Severity | "";
  confidence?: Confidence | "";
  category?: string;
  q?: string;
}

export type SpecFormatName = "auto" | "openapi" | "postman" | "graphql";

/**
 * `POST /api/v1/scans` body (`chaos_kitten/server/schemas.py::ScanRequest`;
 * unknown keys are rejected with 422). With neither `spec_url` nor
 * `spec_content`, the engine probes the target's well-known spec locations.
 */
export interface ScanRequest {
  name?: string;
  target: string;
  spec_url?: string;
  spec_content?: string;
  spec_format?: SpecFormatName;
  graphql_endpoint?: string;
  /** MCP Streamable HTTP endpoints to scan (paths such as `/mcp`, at most 20). */
  mcp_endpoints?: string[];
  headers?: Record<string, string>;
  profiles?: string[];
  exclude_profiles?: string[];
  intensity?: Intensity;
  safety?: {
    destructive_mode?: boolean;
    dry_run?: boolean;
    max_requests?: number;
    max_duration?: number;
    allowed_domains?: string[];
    exclude_paths?: string[];
  };
  executor?: {
    rate_limit?: number;
    max_concurrency?: number;
    per_host_concurrency?: number;
    burst?: number;
    timeout?: Partial<TimeoutConfig>;
    retry?: Partial<RetryConfig>;
    max_response_bytes?: number;
    follow_redirects?: boolean;
    max_redirects?: number;
    verify_tls?: boolean;
    http2?: boolean;
    user_agent?: string;
  };
  auth?: {
    /** Up to 16 named identities; the checks use `default` and `user_b`. */
    identities: Record<string, IdentityConfigInput>;
  };
  scan?: {
    profiles?: string[];
    exclude_profiles?: string[];
    intensity?: Intensity;
    include_endpoints?: string[];
    exclude_endpoints?: string[];
    passive_checks?: boolean;
    auth_checks?: boolean;
    bola_checks?: boolean;
    mass_assignment_checks?: boolean;
    cors_checks?: boolean;
    fuzz?: boolean;
    fuzz_level?: number;
    stateful?: boolean;
    race?: boolean;
    goal?: string;
  };
  llm?: {
    provider?: LLMProvider;
    model?: string;
    temperature?: number;
    max_calls?: number;
    augment_planning?: boolean;
    triage_findings?: boolean;
  };
}

export interface ProfileSummary {
  id: string;
  name: string;
  category: ProfileCategory;
  check: string;
  severity: Severity;
  description: string;
  tags: string[];
  cwe: string[];
  owasp: string[];
  default_enabled: boolean;
  experimental: boolean;
  payload_count: number;
}

/**
 * With only `base_url`, the server looks for the spec at well-known locations.
 * With `mcp_endpoints` (and `base_url`), it lists those MCP servers' tools live
 * through the scan's scoped client (`initialize` + `tools/list` only); without
 * a spec that is an MCP-only preview, as the scan would be. `auth` and
 * `allowed_domains` mean the same as in {@link ScanRequest}.
 */
export interface SpecPreviewRequest {
  spec_content?: string;
  spec_url?: string;
  base_url?: string;
  spec_format?: SpecFormatName;
  mcp_endpoints?: string[];
  auth?: { identities: Record<string, IdentityConfigInput> };
  allowed_domains?: string[];
}

/** `PreviewMcp`: an MCP server or tool in a preview, with what a safe scan does with it. */
export interface SpecPreviewMcp {
  endpoint: string;
  kind: "server" | "tool";
  tool: string | null;
  title: string | null;
  /** `readOnlyHint: true` and not destructive, as the server annotates it. */
  read_only: boolean;
  /** A safe scan never calls it (it may change state; needs destructive mode). */
  may_change_state: boolean;
  /** `"<name> <version>"` from `initialize` (servers only). */
  server: string | null;
  protocol_version: string | null;
}

export interface SpecPreviewEndpoint {
  key: string;
  method: string;
  path: string;
  summary: string | null;
  requires_auth: boolean;
  parameters: { name: string; location: ParamLocation; required: boolean }[];
  /** Set for MCP endpoints (`null` for REST and GraphQL operations). */
  mcp?: SpecPreviewMcp | null;
}

export interface SpecPreview {
  title: string | null;
  version: string | null;
  spec_format: string;
  servers: string[];
  endpoints: SpecPreviewEndpoint[];
  warnings: string[];
  /** The spec URL used: the given one or the discovered one (`null` for inline specs). */
  source?: string | null;
}

/** Envelope codes the server emits (`chaos_kitten/server/errors.py`). */
export type ApiErrorCode =
  | "not_found"
  | "validation_error"
  | "conflict"
  | "unauthorized"
  | "forbidden"
  | "bad_request"
  | "method_not_allowed"
  | "payload_too_large"
  | "too_many_requests"
  | "too_many_scans"
  | "unavailable"
  | "internal";

export interface ApiErrorEnvelope {
  error: { code: ApiErrorCode | (string & {}); message: string; details?: unknown };
}
