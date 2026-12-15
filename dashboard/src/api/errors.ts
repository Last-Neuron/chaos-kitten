import type { ApiErrorEnvelope } from "./types";

/** Codes from the server error envelope plus two client-side ones. */
export type ClientErrorCode = "network" | "invalid_response";

/**
 * Every failed API call rejects with an `ApiError`, whatever went wrong:
 * an error envelope from the server, a non-JSON error page from a proxy,
 * or the server being unreachable (`status === 0`, `code === "network"`).
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }

  get isUnauthorized(): boolean {
    return this.status === 401 || this.code === "unauthorized";
  }

  get isNotFound(): boolean {
    return this.status === 404 || this.code === "not_found";
  }

  get isValidation(): boolean {
    return this.status === 422 || this.code === "validation_error";
  }

  get isNetwork(): boolean {
    return this.code === "network";
  }
}

/**
 * Fallback codes for error responses without the JSON envelope (e.g. a proxy
 * error page). Mirrors `chaos_kitten/server/errors.py`. A 403 is *not*
 * "unauthorized": it means the request was refused (cross-site origin), and a
 * new token would not help, so it must not open the token prompt.
 */
const STATUS_CODES: Record<number, string> = {
  400: "bad_request",
  401: "unauthorized",
  403: "forbidden",
  404: "not_found",
  405: "method_not_allowed",
  409: "conflict",
  413: "payload_too_large",
  422: "validation_error",
  429: "too_many_requests",
  503: "unavailable",
};

function isEnvelope(value: unknown): value is ApiErrorEnvelope {
  if (typeof value !== "object" || value === null || !("error" in value)) return false;
  const err = value.error;
  return (
    typeof err === "object" &&
    err !== null &&
    typeof (err as { message?: unknown }).message === "string"
  );
}

/** FastAPI's default 422 shape (`{"detail": [...]}`), in case the server forwards it. */
function isFastApiDetail(value: unknown): value is { detail: unknown } {
  return typeof value === "object" && value !== null && "detail" in value;
}

/** Build an `ApiError` from a non-2xx response body (already read as text). */
export function errorFromResponse(status: number, statusText: string, bodyText: string): ApiError {
  let parsed: unknown = undefined;
  if (bodyText) {
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      parsed = undefined;
    }
  }
  if (isEnvelope(parsed)) {
    return new ApiError(status, parsed.error.code, parsed.error.message, parsed.error.details);
  }
  const code = STATUS_CODES[status] ?? (status >= 500 ? "internal" : "bad_request");
  if (isFastApiDetail(parsed)) {
    const detail = parsed.detail;
    const message = typeof detail === "string" ? detail : defaultMessage(status, statusText);
    return new ApiError(status, code, message, typeof detail === "string" ? undefined : detail);
  }
  return new ApiError(status, code, defaultMessage(status, statusText));
}

function defaultMessage(status: number, statusText: string): string {
  if (status === 401) return "This server requires an API token.";
  if (status === 404) return "Not found — the kitten looked everywhere.";
  if (status >= 500) return `The server hit an internal error (${status}${statusText ? ` ${statusText}` : ""}).`;
  return `Request failed with status ${status}${statusText ? ` ${statusText}` : ""}.`;
}

export function networkError(cause: unknown): ApiError {
  const err = new ApiError(
    0,
    "network",
    "Could not reach the Chaos Kitten server. Is `chaos-kitten serve` still running?",
  );
  (err as { cause?: unknown }).cause = cause;
  return err;
}

/**
 * Flatten validation `details` into `{ "safety.max_requests": "message" }`.
 * Accepts pydantic-style `[{loc: ["body", "target"], msg}]` lists and plain
 * `{field: message}` objects.
 */
export function fieldErrors(error: unknown): Record<string, string> {
  if (!(error instanceof ApiError) || !error.isValidation) return {};
  const details = error.details;
  const out: Record<string, string> = {};
  if (Array.isArray(details)) {
    for (const item of details as unknown[]) {
      if (typeof item !== "object" || item === null) continue;
      const { loc, msg } = item as { loc?: unknown; msg?: unknown };
      if (!Array.isArray(loc) || typeof msg !== "string") continue;
      const path = (loc as unknown[])
        .filter((p) => p !== "body")
        .map((p) => String(p))
        .join(".");
      out[path || "_"] = msg;
    }
  } else if (typeof details === "object" && details !== null) {
    for (const [key, value] of Object.entries(details as Record<string, unknown>)) {
      if (typeof value === "string") out[key] = value;
    }
  }
  return out;
}

/** A short human message for any thrown value. */
export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  return "Something went wrong.";
}
