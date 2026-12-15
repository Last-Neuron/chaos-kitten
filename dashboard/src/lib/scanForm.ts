import type { IdentityConfigInput, Intensity, ScanRequest, SpecPreviewRequest } from "../api/types";

/**
 * How the spec is provided. The spec is optional: with `"auto"` nothing is
 * sent and the engine probes the target's well-known spec URLs
 * (`/openapi.json`, `/openapi.yaml`, `/swagger.json`, `/v3/api-docs`, ...).
 */
export type SpecMode = "auto" | "upload" | "paste" | "url";
export type AuthKind = "none" | "bearer" | "api_key" | "basic";

export interface IdentityForm {
  kind: AuthKind;
  token: string;
  apiKeyName: string;
  apiKeyValue: string;
  apiKeyLocation: "header" | "query" | "cookie";
  username: string;
  password: string;
}

export interface ScanFormState {
  name: string;
  target: string;
  specMode: SpecMode;
  specContent: string;
  specFileName: string;
  specUrl: string;
  profiles: string[];
  intensity: Intensity;
  destructive: boolean;
  destructiveConfirm: string;
  dryRun: boolean;
  maxRequests: string;
  allowedDomains: string;
  passiveChecks: boolean;
  auth: IdentityForm;
  secondIdentity: boolean;
  authB: IdentityForm;
  fuzz: boolean;
  stateful: boolean;
  race: boolean;
  goal: string;
  /** MCP server endpoints (`target.mcp_endpoints`): one input per row; empty rows are ignored. */
  mcpEndpoints: string[];
}

export const MAX_SPEC_BYTES = 10 * 1024 * 1024;
/** Same limit as the server (`config/schema.py::MAX_MCP_ENDPOINTS`). */
export const MAX_MCP_ENDPOINTS = 20;
const MAX_MCP_ENDPOINT_CHARS = 2048;

export function emptyIdentity(): IdentityForm {
  return { kind: "none", token: "", apiKeyName: "X-API-Key", apiKeyValue: "", apiKeyLocation: "header", username: "", password: "" };
}

export function initialScanForm(profiles: string[] = [], maxRequests: number | null = 10_000): ScanFormState {
  return {
    name: "",
    target: "",
    specMode: "auto",
    specContent: "",
    specFileName: "",
    specUrl: "",
    profiles,
    intensity: "medium",
    destructive: false,
    destructiveConfirm: "",
    dryRun: false,
    maxRequests: maxRequests === null ? "" : String(maxRequests),
    allowedDomains: "",
    passiveChecks: true,
    auth: emptyIdentity(),
    secondIdentity: false,
    authB: { ...emptyIdentity(), kind: "bearer" },
    fuzz: false,
    stateful: false,
    race: false,
    goal: "",
    mcpEndpoints: [],
  };
}

export function parseHttpUrl(value: string): URL | null {
  try {
    const url = new URL(value.trim());
    if ((url.protocol === "http:" || url.protocol === "https:") && url.hostname) return url;
  } catch {
    /* invalid */
  }
  return null;
}

/** The phrase a user must type to enable destructive mode: the target host. */
export function destructivePhrase(target: string): string {
  return parseHttpUrl(target)?.host ?? "destroy";
}

export function splitList(value: string): string[] {
  return value
    .split(/[\s,]+/)
    .map((v) => v.trim())
    .filter(Boolean);
}

const DOMAIN_RE = /^(\*\.)?(?=.{1,253}(:\d+)?$)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?$/i;

export type ScanFormErrors = Partial<Record<string, string>>;

/**
 * Why an MCP endpoint is invalid (`null` when it is fine), with the server's
 * rules (`config/schema.py::_check_mcp_endpoint`): a path that starts with a
 * single `/`, or an absolute http(s) URL with a host; no whitespace, control
 * characters, braces, backslashes or `#` fragments.
 */
export function mcpEndpointProblem(raw: string): string | null {
  const value = raw.trim();
  if (!value) return "Enter a path such as /mcp.";
  if (value.length > MAX_MCP_ENDPOINT_CHARS) return `Keep it under ${MAX_MCP_ENDPOINT_CHARS} characters.`;
  // eslint-disable-next-line no-control-regex
  if (/[\s\x00-\x1f\x7f{}#\\]/.test(value)) return "No spaces, braces, backslashes or #fragments: use a path like /mcp.";
  if (value.startsWith("//")) return "Ambiguous: use a path like /mcp or a full URL.";
  if (value.startsWith("/")) return null;
  if (parseHttpUrl(value)) return null;
  return "Use a path on the target (/mcp) or an absolute http(s) URL.";
}

/** The non-empty, trimmed MCP endpoints of the form, in order. */
export function mcpEndpointList(form: Pick<ScanFormState, "mcpEndpoints">): string[] {
  return form.mcpEndpoints.map((e) => e.trim()).filter(Boolean);
}

/** True when `host` is the target's host or matches an extra allowed domain (`*.example.com`). */
function hostInScope(host: string, target: string, allowedDomains: string): boolean {
  const h = host.toLowerCase();
  const targetHost = parseHttpUrl(target)?.hostname.toLowerCase();
  if (targetHost && h === targetHost) return true;
  return splitList(allowedDomains).some((d) => {
    const domain = d.toLowerCase().replace(/:\d+$/, "");
    if (domain.startsWith("*.")) return h.endsWith(domain.slice(1)) && h.length > domain.length - 1;
    return h === domain;
  });
}

function validateMcpEndpoints(form: ScanFormState, errors: ScanFormErrors): void {
  const seen = new Set<string>();
  let count = 0;
  form.mcpEndpoints.forEach((raw, i) => {
    const value = raw.trim();
    if (!value) return; // empty rows are not sent
    count += 1;
    const key = `mcpEndpoints.${i}`;
    const problem = mcpEndpointProblem(value);
    if (problem) {
      errors[key] = problem;
    } else if (seen.has(value)) {
      errors[key] = `${value} is listed twice.`;
    } else if (!value.startsWith("/")) {
      const url = parseHttpUrl(value);
      if (url && parseHttpUrl(form.target) && !hostInScope(url.hostname, form.target, form.allowedDomains)) {
        errors[key] = `${url.hostname} is not the target host: add it to Extra allowed domains (Safety) or use a path on the target.`;
      }
    }
    seen.add(value);
  });
  if (count > MAX_MCP_ENDPOINTS) errors.mcpEndpoints = `At most ${MAX_MCP_ENDPOINTS} MCP servers per scan.`;
}

function validateIdentity(id: IdentityForm, prefix: string, errors: ScanFormErrors): void {
  switch (id.kind) {
    case "none":
      return;
    case "bearer":
      if (!id.token.trim()) errors[`${prefix}.token`] = "Paste the bearer token (without the “Bearer ” prefix).";
      return;
    case "api_key":
      if (!id.apiKeyName.trim()) errors[`${prefix}.apiKeyName`] = "Name of the header, query parameter or cookie.";
      if (!id.apiKeyValue.trim()) errors[`${prefix}.apiKeyValue`] = "The API key value is required.";
      return;
    case "basic":
      if (!id.username.trim()) errors[`${prefix}.username`] = "Username is required.";
      if (!id.password) errors[`${prefix}.password`] = "Password is required.";
      return;
  }
}

export function validateScanForm(form: ScanFormState): ScanFormErrors {
  const errors: ScanFormErrors = {};
  if (!form.target.trim()) errors.target = "Where should the kitten pounce? Enter the API base URL.";
  else if (!parseHttpUrl(form.target)) errors.target = "Use an absolute http(s) URL, e.g. http://127.0.0.1:5000";

  if (form.specMode === "auto") {
    // Nothing to check: the engine looks for a spec on the target.
  } else if (form.specMode === "url") {
    if (!form.specUrl.trim()) errors.specUrl = "Enter the URL of an OpenAPI, Postman or GraphQL spec.";
    else if (!parseHttpUrl(form.specUrl)) errors.specUrl = "Use an absolute http(s) URL.";
  } else if (!form.specContent.trim()) {
    errors.specContent = form.specMode === "upload" ? "Choose a spec file to upload." : "Paste your OpenAPI, Postman or GraphQL spec.";
  } else if (new Blob([form.specContent]).size > MAX_SPEC_BYTES) {
    errors.specContent = "Specs larger than 10 MiB are not accepted.";
  }

  if (form.profiles.length === 0) errors.profiles = "Pick at least one attack profile.";

  if (form.maxRequests.trim()) {
    const n = Number(form.maxRequests);
    if (!Number.isInteger(n) || n < 1 || n > 1_000_000) errors.maxRequests = "A whole number between 1 and 1,000,000.";
  }

  const badDomain = splitList(form.allowedDomains).find((d) => !DOMAIN_RE.test(d));
  if (badDomain) errors.allowedDomains = `“${badDomain}” is not a host name (use api.example.com or *.example.com).`;

  if (form.destructive && form.destructiveConfirm.trim() !== destructivePhrase(form.target)) {
    errors.destructiveConfirm = `Type “${destructivePhrase(form.target)}” to confirm destructive mode.`;
  }

  validateIdentity(form.auth, "auth", errors);
  if (form.secondIdentity) {
    if (form.authB.kind === "none") errors["authB.kind"] = "The second identity needs credentials for a different user.";
    validateIdentity(form.authB, "authB", errors);
  }

  if (form.goal.length > 500) errors.goal = "Keep the goal under 500 characters.";
  validateMcpEndpoints(form, errors);
  return errors;
}

export function identityToConfig(id: IdentityForm): IdentityConfigInput | undefined {
  switch (id.kind) {
    case "none":
      return undefined;
    case "bearer":
      return { type: "bearer", token: id.token.trim().replace(/^Bearer\s+/i, "") };
    case "api_key":
      return { type: "api_key", name: id.apiKeyName.trim(), value: id.apiKeyValue.trim(), location: id.apiKeyLocation };
    case "basic":
      return { type: "basic", username: id.username.trim(), password: id.password };
  }
}

/**
 * The `POST /api/v1/specs/preview` body for the current form, or `null` when
 * there is nothing to preview yet. In `"auto"` mode only `base_url` is sent and
 * the server looks for a spec the same way the engine does. MCP endpoints are
 * listed with the default identity's credentials (like the scan); with
 * `"auto"` and MCP endpoints, only the MCP servers are previewed, as only
 * they are scanned.
 */
export function buildPreviewRequest(form: ScanFormState): SpecPreviewRequest | null {
  const target = form.target.trim();
  const base = parseHttpUrl(target) ? { base_url: target.replace(/\/+$/, "") } : {};
  const mcp = mcpEndpointList(form);
  const mcpPart: Partial<SpecPreviewRequest> = {};
  if (mcp.length && "base_url" in base) {
    mcpPart.mcp_endpoints = mcp;
    const def = identityToConfig(form.auth);
    if (def) mcpPart.auth = { identities: { default: def } };
    const domains = splitList(form.allowedDomains);
    if (domains.length) mcpPart.allowed_domains = domains;
  }
  switch (form.specMode) {
    case "auto":
      return "base_url" in base ? { ...base, ...mcpPart } : null;
    case "url":
      return parseHttpUrl(form.specUrl) ? { spec_url: form.specUrl.trim(), ...base, ...mcpPart } : null;
    case "upload":
    case "paste":
      return form.specContent.trim() ? { spec_content: form.specContent, ...base, ...mcpPart } : null;
  }
}

/** Translate the form into the `POST /api/v1/scans` body. */
export function buildScanRequest(form: ScanFormState, opts: { llmAvailable?: boolean } = {}): ScanRequest {
  const req: ScanRequest = { target: form.target.trim().replace(/\/+$/, "") };
  if (form.name.trim()) req.name = form.name.trim();
  const mcp = mcpEndpointList(form);
  if (mcp.length) req.mcp_endpoints = mcp;
  if (form.specMode === "url") req.spec_url = form.specUrl.trim();
  else if (form.specMode !== "auto") req.spec_content = form.specContent;
  req.profiles = [...form.profiles];
  req.intensity = form.intensity;

  const safety: NonNullable<ScanRequest["safety"]> = {
    destructive_mode: form.destructive,
    dry_run: form.dryRun,
  };
  if (form.maxRequests.trim()) safety.max_requests = Number(form.maxRequests);
  const domains = splitList(form.allowedDomains);
  if (domains.length) safety.allowed_domains = domains;
  req.safety = safety;

  const identities: NonNullable<ScanRequest["auth"]>["identities"] = {};
  const def = identityToConfig(form.auth);
  if (def) identities.default = def;
  if (form.secondIdentity) {
    const b = identityToConfig(form.authB);
    if (b) identities.user_b = b;
  }
  if (identities.default || identities.user_b) req.auth = { identities };

  const scan: NonNullable<ScanRequest["scan"]> = {
    fuzz: form.fuzz,
    stateful: form.stateful,
    race: form.race,
    passive_checks: form.passiveChecks,
  };
  if (opts.llmAvailable && form.goal.trim()) scan.goal = form.goal.trim();
  req.scan = scan;
  return req;
}

/** Map server-side validation paths (`safety.max_requests`) to form fields. */
export const SERVER_FIELD_MAP: Record<string, string> = {
  target: "target",
  spec_url: "specUrl",
  spec_content: "specContent",
  base_url: "target",
  profiles: "profiles",
  "safety.max_requests": "maxRequests",
  "safety.allowed_domains": "allowedDomains",
  "scan.goal": "goal",
  name: "name",
  mcp_endpoints: "mcpEndpoints",
  "target.mcp_endpoints": "mcpEndpoints",
  allowed_domains: "allowedDomains",
};

/**
 * The form field of a server validation path: exact matches first, then
 * without list indices (`mcp_endpoints.3` is the whole MCP list, as the
 * server's indices skip the form's empty rows).
 */
export function formFieldFor(path: string): string | undefined {
  return SERVER_FIELD_MAP[path] ?? SERVER_FIELD_MAP[path.replace(/(\.\d+)+$/, "")];
}
