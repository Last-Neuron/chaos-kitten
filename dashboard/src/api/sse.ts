import { ApiError, errorFromResponse, networkError } from "./errors";
import { EVENT_TYPES, type EventType, type Finding, type ScanEvent } from "./types";

// ---------------------------------------------------------------------------
// Wire-format parser (WHATWG "server-sent events" interpretation rules), fed
// by the fetch()-based reader below.
// ---------------------------------------------------------------------------

export interface SseMessage {
  /** Event type (`event:` field), `"message"` when absent. */
  event: string;
  data: string;
  /** The last event ID buffer at dispatch time (persists across events). */
  id: string;
  retry?: number;
}

export interface SseParser {
  /** Feed a chunk of the stream (chunks may split lines anywhere). */
  push(chunk: string): void;
  /** Signal end of stream; an incomplete trailing event is discarded per spec. */
  end(): void;
}

export interface SseParserOptions {
  /**
   * Called as soon as a valid `retry:` field is parsed (per the spec it sets
   * the reconnection time immediately, even in a block without `data:`).
   */
  onRetry?: (ms: number) => void;
}

export function createSseParser(onMessage: (message: SseMessage) => void, options: SseParserOptions = {}): SseParser {
  let buffer = "";
  let data: string[] = [];
  let eventType = "";
  let lastId = "";
  let retry: number | undefined;
  let sawCarriageReturn = false;

  const dispatch = () => {
    if (data.length === 0) {
      eventType = "";
      retry = undefined;
      return;
    }
    const message: SseMessage = { event: eventType || "message", data: data.join("\n"), id: lastId };
    if (retry !== undefined) message.retry = retry;
    data = [];
    eventType = "";
    retry = undefined;
    onMessage(message);
  };

  const processLine = (line: string) => {
    if (line === "") {
      dispatch();
      return;
    }
    if (line.startsWith(":")) return; // comment / heartbeat
    const colon = line.indexOf(":");
    let field: string;
    let value: string;
    if (colon === -1) {
      field = line;
      value = "";
    } else {
      field = line.slice(0, colon);
      value = line.slice(colon + 1);
      if (value.startsWith(" ")) value = value.slice(1);
    }
    switch (field) {
      case "data":
        data.push(value);
        break;
      case "event":
        eventType = value;
        break;
      case "id":
        if (!value.includes("\u0000")) lastId = value;
        break;
      case "retry":
        if (/^\d+$/.test(value)) {
          retry = Number(value);
          options.onRetry?.(retry);
        }
        break;
      default:
        break; // unknown fields are ignored
    }
  };

  return {
    push(chunk: string) {
      // A "\r\n" pair split across chunks must count as one line break.
      if (sawCarriageReturn && chunk.startsWith("\n")) chunk = chunk.slice(1);
      sawCarriageReturn = false;
      buffer += chunk;
      let start = 0;
      for (let i = 0; i < buffer.length; i++) {
        const ch = buffer[i];
        if (ch === "\r" || ch === "\n") {
          processLine(buffer.slice(start, i));
          if (ch === "\r") {
            if (i + 1 < buffer.length) {
              if (buffer[i + 1] === "\n") i++;
            } else {
              sawCarriageReturn = true;
            }
          }
          start = i + 1;
        }
      }
      buffer = buffer.slice(start);
    },
    end() {
      buffer = "";
      data = [];
      eventType = "";
    },
  };
}

/** Serialize one event in the server's wire format (used by the mock server). */
export function formatSseEvent(event: { seq: number; type: string; data: unknown }): string {
  const json = JSON.stringify(event);
  return `id: ${event.seq}\nevent: ${event.type}\ndata: ${json}\n\n`;
}

// ---------------------------------------------------------------------------
// ScanEvent decoding
// ---------------------------------------------------------------------------

const KNOWN_TYPES = new Set<string>(EVENT_TYPES);

/**
 * `finding` events carry the Finding without `evidence.exchanges` and
 * `evidence.baseline` (they can be large); give them the full shape so the
 * UI can treat live and stored findings alike.
 */
function normalizeFinding(data: object): Finding {
  const finding = data as Finding;
  const raw = (finding as { evidence?: unknown }).evidence;
  const evidence = typeof raw === "object" && raw !== null ? (raw as Partial<Finding["evidence"]>) : {};
  return {
    ...finding,
    evidence: {
      summary: typeof evidence.summary === "string" ? evidence.summary : "",
      matched: Array.isArray(evidence.matched) ? evidence.matched : [],
      exchanges: Array.isArray(evidence.exchanges) ? evidence.exchanges : [],
      baseline: evidence.baseline ?? null,
    },
  };
}

/**
 * Decode the JSON `data:` payload of one SSE message into a `ScanEvent`.
 * Returns `null` for anything malformed (never throws): a broken event must
 * not take down the live view.
 */
export function parseScanEventData(raw: string, lastEventId = "", fallbackType = ""): ScanEvent | null {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const obj = value as Record<string, unknown>;
  const type = typeof obj.type === "string" ? obj.type : fallbackType;
  if (!KNOWN_TYPES.has(type)) return null;
  let seq = typeof obj.seq === "number" ? obj.seq : Number.NaN;
  if (!Number.isFinite(seq) && /^\d+$/.test(lastEventId)) seq = Number(lastEventId);
  if (!Number.isFinite(seq)) return null;
  let data: object = typeof obj.data === "object" && obj.data !== null ? obj.data : {};
  if (type === "finding") {
    if (typeof (data as { id?: unknown }).id !== "string") return null;
    data = normalizeFinding(data);
  }
  return {
    seq,
    scan_id: typeof obj.scan_id === "string" ? obj.scan_id : "",
    type: type as EventType,
    ts: typeof obj.ts === "string" ? obj.ts : new Date().toISOString(),
    data,
  } as ScanEvent;
}

// ---------------------------------------------------------------------------
// Live stream over fetch() (Authorization header, Last-Event-ID resume)
// ---------------------------------------------------------------------------

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export type StreamStatus = "connecting" | "open" | "reconnecting" | "closed" | "error";

export interface ScanEventStreamOptions {
  /** URL of `/api/v1/scans/{id}/events` (never carries credentials). */
  url: string;
  fetch: FetchLike;
  /** Extra request headers, read on every (re)connect so a new token applies at once. */
  headers?: () => Record<string, string>;
  onEvent: (event: ScanEvent) => void;
  onStatus?: (status: StreamStatus) => void;
  /** The server answered 401: the token is missing or wrong (no retries). */
  onUnauthorized?: (error: ApiError) => void;
  /** Terminal failure (non-retryable status, or retries exhausted). */
  onError?: (error: ApiError) => void;
  /** Reconnect attempts in a row without receiving a new event (default 8). */
  maxRetries?: number;
  /** First backoff delay in ms after an error (doubles, capped at 15 s). */
  baseDelayMs?: number;
  /** Reconnection delay after a clean end of stream, until the server sends `retry:` (default 3000). */
  retryMs?: number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

const MAX_BACKOFF_MS = 15_000;
const STREAM_TYPE = "text/event-stream";

/** Statuses worth retrying: the server or a proxy may recover. */
function retryable(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

/**
 * Follows `/api/v1/scans/{id}/events` with `fetch()` instead of
 * `EventSource`, so the API token travels in the `Authorization` header and
 * never in a URL (where it would land in history, logs and proxies).
 *
 * Same semantics as `EventSource`:
 *
 * * parses the wire format with {@link createSseParser}, honours `retry:`;
 * * reconnects after the stream ends or the network drops, sending
 *   `Last-Event-ID: <last seq>` so the server replays only what was missed;
 * * drops events whose `seq` it has already seen.
 *
 * Plus what the dashboard needs:
 *
 * * stops for good after `scan.finished`, on `204 No Content` (the scan is
 *   over and nothing is left to replay) and on non-retryable errors
 *   (401 → `onUnauthorized`, 404 …);
 * * exponential backoff on errors, giving up after `maxRetries` reconnects
 *   in a row that brought no new event.
 */
export class ScanEventStream {
  private lastSeq = 0;
  private failures = 0;
  private timer: unknown = null;
  private controller: AbortController | null = null;
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private stopped = false;
  private retryMs: number;
  private readonly opts: Required<
    Omit<ScanEventStreamOptions, "onStatus" | "onUnauthorized" | "onError" | "headers">
  > &
    Pick<ScanEventStreamOptions, "onStatus" | "onUnauthorized" | "onError" | "headers">;

  constructor(options: ScanEventStreamOptions) {
    this.opts = {
      maxRetries: 8,
      baseDelayMs: 1000,
      retryMs: 3000,
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (handle) => {
        clearTimeout(handle as ReturnType<typeof setTimeout>);
      },
      ...options,
    };
    this.retryMs = this.opts.retryMs;
  }

  get lastSequence(): number {
    return this.lastSeq;
  }

  start(): this {
    this.stopped = false;
    void this.connect();
    return this;
  }

  close(): void {
    this.stopped = true;
    if (this.timer !== null) {
      this.opts.clearTimer(this.timer);
      this.timer = null;
    }
    this.controller?.abort();
    this.controller = null;
    void this.reader?.cancel().catch(() => undefined);
    this.reader = null;
  }

  /** `close()` may run while a fetch or read is pending; a method call is re-read after every `await`. */
  private isStopped(): boolean {
    return this.stopped;
  }

  private setStatus(status: StreamStatus): void {
    if (!this.stopped || status === "closed") this.opts.onStatus?.(status);
  }

  private finish(status: "closed" | "error", error?: ApiError): void {
    this.close();
    if (error) this.opts.onError?.(error);
    this.opts.onStatus?.(status);
  }

  private schedule(delay: number): void {
    this.setStatus("reconnecting");
    this.timer = this.opts.setTimer(() => {
      this.timer = null;
      if (!this.stopped) void this.connect();
    }, delay);
  }

  /** After an error: exponential backoff; gives up after `maxRetries` attempts in a row. */
  private retryAfterError(error: ApiError): void {
    if (this.stopped) return;
    if (this.failures >= this.opts.maxRetries) {
      this.finish("error", error);
      return;
    }
    const delay = Math.min(this.opts.baseDelayMs * 2 ** this.failures, MAX_BACKOFF_MS);
    this.failures += 1;
    this.schedule(delay);
  }

  private async connect(): Promise<void> {
    if (this.stopped) return;
    this.setStatus(this.lastSeq === 0 && this.failures === 0 ? "connecting" : "reconnecting");
    const controller = new AbortController();
    this.controller = controller;
    const headers: Record<string, string> = {
      Accept: STREAM_TYPE,
      "Cache-Control": "no-cache",
      ...(this.opts.headers?.() ?? {}),
    };
    if (this.lastSeq > 0) headers["Last-Event-ID"] = String(this.lastSeq);

    let response: Response;
    try {
      response = await this.opts.fetch(this.opts.url, {
        method: "GET",
        headers,
        cache: "no-store",
        credentials: "same-origin",
        signal: controller.signal,
      });
    } catch (cause) {
      if (this.isStopped() || controller.signal.aborted) return;
      this.retryAfterError(networkError(cause));
      return;
    }
    if (this.isStopped() || this.controller !== controller) {
      void response.body?.cancel().catch(() => undefined);
      return;
    }
    if (response.status === 204) {
      // The scan is over and every event was delivered: nothing will ever come.
      this.finish("closed");
      return;
    }
    if (!response.ok) {
      const text = await response.text().catch(() => "");
      const error = errorFromResponse(response.status, response.statusText, text);
      if (error.isUnauthorized) {
        this.opts.onUnauthorized?.(error);
        this.finish("error", error);
      } else if (retryable(response.status)) {
        this.retryAfterError(error);
      } else {
        this.finish("error", error);
      }
      return;
    }
    const type = response.headers.get("Content-Type") ?? "";
    if (!type.toLowerCase().startsWith(STREAM_TYPE) || !response.body) {
      void response.body?.cancel().catch(() => undefined);
      this.retryAfterError(
        new ApiError(response.status, "invalid_response", `Expected an event stream, got ${type || "no content type"}.`),
      );
      return;
    }

    this.setStatus("open");
    const received = await this.read(response.body, controller);
    if (this.isStopped() || this.controller !== controller) return;
    this.controller = null;
    if (received.error) {
      this.retryAfterError(received.error);
    } else if (received.fresh) {
      // A clean end after progress: reconnect like EventSource does.
      this.failures = 0;
      this.schedule(this.retryMs);
    } else {
      // Ended without delivering anything new: back off so a server that
      // keeps closing right away is not hammered.
      this.retryAfterError(new ApiError(0, "network", "The event stream ended without new events."));
    }
  }

  /** Pump one response body through the parser; reports whether new events arrived. */
  private async read(
    body: ReadableStream<Uint8Array>,
    controller: AbortController,
  ): Promise<{ fresh: boolean; error?: ApiError }> {
    const reader = body.getReader();
    this.reader = reader;
    const decoder = new TextDecoder();
    let fresh = false;
    const parser = createSseParser(
      (message) => {
        if (this.stopped || this.controller !== controller) return;
        const event = parseScanEventData(message.data, message.id, message.event === "message" ? "" : message.event);
        if (!event || event.seq <= this.lastSeq) return;
        this.lastSeq = event.seq;
        fresh = true;
        this.failures = 0;
        this.opts.onEvent(event);
        if (event.type === "scan.finished") this.finish("closed");
      },
      {
        onRetry: (ms) => {
          this.retryMs = ms;
        },
      },
    );
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done || this.stopped) break;
        parser.push(decoder.decode(value, { stream: true }));
      }
      parser.push(decoder.decode());
      parser.end();
      return { fresh };
    } catch (cause) {
      if (this.stopped) return { fresh };
      return { fresh, error: networkError(cause) };
    } finally {
      if (this.reader === reader) this.reader = null;
      try {
        reader.releaseLock();
      } catch {
        /* a read may still be pending after cancel(); the stream is gone anyway */
      }
    }
  }
}
