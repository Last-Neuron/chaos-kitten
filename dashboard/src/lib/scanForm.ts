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
}

export const MAX_SPEC_BYTES = 10 * 1024 * 1024;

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
 * the server looks for a spec the same way the engine does.
 */
export function buildPreviewRequest(form: ScanFormState): SpecPreviewRequest | null {
  const target = form.target.trim();
  const base = parseHttpUrl(target) ? { base_url: target.replace(/\/+$/, "") } : {};
  switch (form.specMode) {
    case "auto":
      return "base_url" in base ? base : null;
    case "url":
      return parseHttpUrl(form.specUrl) ? { spec_url: form.specUrl.trim(), ...base } : null;
    case "upload":
    case "paste":
      return form.specContent.trim() ? { spec_content: form.specContent, ...base } : null;
  }
}

/** Translate the form into the `POST /api/v1/scans` body. */
export function buildScanRequest(form: ScanFormState, opts: { llmAvailable?: boolean } = {}): ScanRequest {
  const req: ScanRequest = { target: form.target.trim().replace(/\/+$/, "") };
  if (form.name.trim()) req.name = form.name.trim();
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
};
