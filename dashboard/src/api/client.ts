import { ApiError, errorFromResponse, networkError } from "./errors";
import { ScanEventStream, type FetchLike, type StreamStatus } from "./sse";
import type {
  AttackProfile,
  ConfigDefaults,
  Finding,
  FindingListParams,
  HealthResponse,
  Page,
  ProfileSummary,
  ReportFormat,
  ScanEvent,
  ScanListParams,
  ScanRequest,
  ScanResult,
  ScanSummary,
  ServerInfo,
  SpecPreview,
  SpecPreviewRequest,
} from "./types";

export const API_PREFIX = "/api/v1";

export interface ApiClientOptions {
  /** Origin (or path prefix) of the server; "" = same origin. */
  baseUrl?: string;
  fetch?: FetchLike;
  /** Current API token (read on every request so a new token applies at once). */
  getToken?: () => string | null;
  /** Called whenever any request (event streams included) comes back 401. */
  onUnauthorized?: (error: ApiError) => void;
}

type Query = Record<string, string | number | boolean | null | undefined>;

interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
}

export interface DownloadedFile {
  blob: Blob;
  filename: string;
}

/** Parse `Content-Disposition` for a filename (RFC 6266, incl. `filename*`). */
export function filenameFromDisposition(header: string | null): string | null {
  if (!header) return null;
  const star = /filename\*\s*=\s*(?:UTF-8|utf-8)''([^;]+)/.exec(header);
  if (star?.[1]) {
    try {
      return decodeURIComponent(star[1].trim());
    } catch {
      /* fall through to the plain parameter */
    }
  }
  const plain = /filename\s*=\s*"?([^";]+)"?/.exec(header);
  return plain?.[1]?.trim() ?? null;
}

/** File extensions per format (`chaos_kitten/reporting/api.py::FORMAT_EXTENSIONS`). */
export const REPORT_EXTENSIONS: Record<ReportFormat, string> = {
  html: ".html",
  json: ".json",
  markdown: ".md",
  sarif: ".sarif",
  junit: ".junit.xml",
  pdf: ".pdf",
};

/** The server's report file name (used when `Content-Disposition` is missing). */
export function reportFilename(scanId: string, format: ReportFormat): string {
  return `chaos-kitten-${scanId}${REPORT_EXTENSIONS[format]}`;
}

/**
 * Thin, typed wrapper around the Chaos Kitten REST API (PLAN.md "Server REST
 * API contract"). Stateless apart from its injected dependencies, so tests
 * can build one around a fake `fetch`.
 */
export class ApiClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: FetchLike;
  private readonly getToken: () => string | null;
  private readonly onUnauthorized: ((error: ApiError) => void) | undefined;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = (options.baseUrl ?? "").replace(/\/+$/, "");
    this.fetchImpl = options.fetch ?? ((input, init) => globalThis.fetch(input, init));
    this.getToken = options.getToken ?? (() => null);
    this.onUnauthorized = options.onUnauthorized;
  }

  // ------------------------------------------------------------------ core

  url(path: string, query?: Query): string {
    const params = new URLSearchParams();
    if (query) {
      for (const [key, value] of Object.entries(query)) {
        if (value === undefined || value === null || value === "") continue;
        params.append(key, String(value));
      }
    }
    const qs = params.toString();
    return `${this.baseUrl}${API_PREFIX}${path}${qs ? `?${qs}` : ""}`;
  }

  private headers(hasBody: boolean, accept = "application/json"): Headers {
    const headers = new Headers({ Accept: accept });
    if (hasBody) headers.set("Content-Type", "application/json");
    const token = this.getToken();
    if (token) headers.set("Authorization", `Bearer ${token}`);
    return headers;
  }

  private async send(method: string, path: string, opts: RequestOptions = {}, accept?: string): Promise<Response> {
    const hasBody = opts.body !== undefined;
    const init: RequestInit = {
      method,
      headers: this.headers(hasBody, accept),
      credentials: "same-origin",
    };
    if (hasBody) init.body = JSON.stringify(opts.body);
    if (opts.signal) init.signal = opts.signal;
    let response: Response;
    try {
      response = await this.fetchImpl(this.url(path, opts.query), init);
    } catch (cause) {
      if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
      throw networkError(cause);
    }
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      const error = errorFromResponse(response.status, response.statusText, text);
      if (error.isUnauthorized) this.onUnauthorized?.(error);
      throw error;
    }
    return response;
  }

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const response = await this.send(method, path, opts);
    if (response.status === 204) return undefined as T;
    const text = await response.text();
    if (!text) return undefined as T;
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new ApiError(
        response.status,
        "invalid_response",
        "The server sent a response the dashboard could not understand (expected JSON).",
      );
    }
  }

  // ------------------------------------------------------------- endpoints

  health(signal?: AbortSignal): Promise<HealthResponse> {
    return this.request("GET", "/health", { signal });
  }

  info(signal?: AbortSignal): Promise<ServerInfo> {
    return this.request("GET", "/info", { signal });
  }

  listScans(params: ScanListParams = {}, signal?: AbortSignal): Promise<Page<ScanSummary>> {
    return this.request("GET", "/scans", { query: { ...params }, signal });
  }

  createScan(body: ScanRequest): Promise<ScanSummary> {
    return this.request("POST", "/scans", { body });
  }

  getScan(id: string, signal?: AbortSignal): Promise<ScanResult> {
    return this.request("GET", `/scans/${encodeURIComponent(id)}`, { signal });
  }

  deleteScan(id: string): Promise<void> {
    return this.request("DELETE", `/scans/${encodeURIComponent(id)}`);
  }

  cancelScan(id: string): Promise<ScanSummary> {
    return this.request("POST", `/scans/${encodeURIComponent(id)}/cancel`);
  }

  listFindings(id: string, params: FindingListParams = {}, signal?: AbortSignal): Promise<Page<Finding>> {
    return this.request("GET", `/scans/${encodeURIComponent(id)}/findings`, { query: { ...params }, signal });
  }

  getFinding(id: string, findingId: string, signal?: AbortSignal): Promise<Finding> {
    return this.request("GET", `/scans/${encodeURIComponent(id)}/findings/${encodeURIComponent(findingId)}`, {
      signal,
    });
  }

  listProfiles(signal?: AbortSignal): Promise<ProfileSummary[]> {
    return this.request("GET", "/profiles", { signal });
  }

  getProfile(id: string, signal?: AbortSignal): Promise<AttackProfile> {
    return this.request("GET", `/profiles/${encodeURIComponent(id)}`, { signal });
  }

  previewSpec(body: SpecPreviewRequest): Promise<SpecPreview> {
    return this.request("POST", "/specs/preview", { body });
  }

  configDefaults(signal?: AbortSignal): Promise<ConfigDefaults> {
    return this.request("GET", "/config/defaults", { signal });
  }

  /** Fetch a report with credentials (works when the server requires a token). */
  async downloadReport(id: string, format: ReportFormat, opts: { inline?: boolean } = {}): Promise<DownloadedFile> {
    const response = await this.send(
      "GET",
      `/scans/${encodeURIComponent(id)}/report`,
      { query: { format, inline: opts.inline ? 1 : undefined } },
      "*/*",
    );
    const blob = await response.blob();
    const filename =
      filenameFromDisposition(response.headers.get("Content-Disposition")) ?? reportFilename(id, format);
    return { blob, filename };
  }

  /** The event-stream URL. It never carries the token (that goes in the Authorization header). */
  eventsUrl(id: string): string {
    return this.url(`/scans/${encodeURIComponent(id)}/events`);
  }

  /**
   * Follow a scan's events with `fetch()` (see {@link ScanEventStream}): the
   * token is sent as `Authorization: Bearer`, read anew on every reconnect.
   */
  streamEvents(
    id: string,
    handlers: { onEvent: (event: ScanEvent) => void; onStatus?: (status: StreamStatus) => void },
    options: { maxRetries?: number; baseDelayMs?: number } = {},
  ): ScanEventStream {
    return new ScanEventStream({
      url: this.eventsUrl(id),
      fetch: this.fetchImpl,
      headers: (): Record<string, string> => {
        const token = this.getToken();
        return token ? { Authorization: `Bearer ${token}` } : {};
      },
      onEvent: handlers.onEvent,
      ...(handlers.onStatus ? { onStatus: handlers.onStatus } : {}),
      ...(this.onUnauthorized ? { onUnauthorized: this.onUnauthorized } : {}),
      ...options,
    }).start();
  }
}
