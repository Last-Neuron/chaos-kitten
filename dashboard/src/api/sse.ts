import { EVENT_TYPES, type EventType, type ScanEvent } from "./types";

// ---------------------------------------------------------------------------
// Wire-format parser (WHATWG "server-sent events" interpretation rules).
// Used by the in-browser mock EventSource and handy for fetch-based readers.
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

export function createSseParser(onMessage: (message: SseMessage) => void): SseParser {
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
        if (/^\d+$/.test(value)) retry = Number(value);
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
  const data = typeof obj.data === "object" && obj.data !== null ? obj.data : {};
  return {
    seq,
    scan_id: typeof obj.scan_id === "string" ? obj.scan_id : "",
    type: type as EventType,
    ts: typeof obj.ts === "string" ? obj.ts : new Date().toISOString(),
    data,
  } as ScanEvent;
}

// ---------------------------------------------------------------------------
// Live stream over EventSource with dedupe + manual reconnect
// ---------------------------------------------------------------------------

/** The subset of `EventSource` we rely on (lets tests and the mock plug in). */
export interface EventSourceLike {
  readonly readyState: number;
  onopen: ((this: EventSourceLike, ev: Event) => unknown) | null;
  onerror: ((this: EventSourceLike, ev: Event) => unknown) | null;
  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void): void;
  close(): void;
}

export type EventSourceFactory = (url: string) => EventSourceLike;

export type StreamStatus = "connecting" | "open" | "reconnecting" | "closed" | "error";

export interface ScanEventStreamOptions {
  /** Builds the stream URL; `after` is the last seen sequence number. */
  url: (after: number | null) => string;
  factory: EventSourceFactory;
  onEvent: (event: ScanEvent) => void;
  onStatus?: (status: StreamStatus) => void;
  /** Manual reconnect attempts after the browser gives up (default 8). */
  maxRetries?: number;
  /** First backoff delay in ms (doubles, capped at 15 s). */
  baseDelayMs?: number;
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

const CLOSED = 2;

/**
 * Subscribes to `/api/v1/scans/{id}/events`.
 *
 * * Listens to every named event type (the server sends `event: <type>`, so
 *   `onmessage` alone would never fire) plus unnamed messages.
 * * Drops events whose `seq` it has already seen (history replay after a
 *   reconnect overlaps with what we have).
 * * Closes itself on `scan.finished` — otherwise EventSource would
 *   reconnect forever once the server ends the stream.
 * * While the browser auto-reconnects it sends `Last-Event-ID` itself; if
 *   the browser gives up (`readyState === CLOSED`, e.g. the server restarted
 *   and briefly returned 5xx) we reconnect with `?after=<seq>` and backoff.
 */
export class ScanEventStream {
  private source: EventSourceLike | null = null;
  private lastSeq = 0;
  private retries = 0;
  private timer: unknown = null;
  private stopped = false;
  private readonly opts: Required<Omit<ScanEventStreamOptions, "onStatus">> &
    Pick<ScanEventStreamOptions, "onStatus">;

  constructor(options: ScanEventStreamOptions) {
    this.opts = {
      maxRetries: 8,
      baseDelayMs: 1000,
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (handle) => {
        clearTimeout(handle as ReturnType<typeof setTimeout>);
      },
      ...options,
    };
  }

  get lastSequence(): number {
    return this.lastSeq;
  }

  start(): this {
    this.stopped = false;
    this.connect();
    return this;
  }

  close(): void {
    this.stopped = true;
    if (this.timer !== null) {
      this.opts.clearTimer(this.timer);
      this.timer = null;
    }
    this.source?.close();
    this.source = null;
  }

  private setStatus(status: StreamStatus): void {
    this.opts.onStatus?.(status);
  }

  private connect(): void {
    this.setStatus(this.retries === 0 ? "connecting" : "reconnecting");
    const source = this.opts.factory(this.opts.url(this.lastSeq > 0 ? this.lastSeq : null));
    this.source = source;

    const handle = (ev: MessageEvent<string>, fallbackType: string) => {
      if (this.stopped || this.source !== source) return;
      const event = parseScanEventData(ev.data, ev.lastEventId, fallbackType);
      if (!event || event.seq <= this.lastSeq) return;
      this.lastSeq = event.seq;
      this.opts.onEvent(event);
      if (event.type === "scan.finished") {
        this.close();
        this.setStatus("closed");
      }
    };

    for (const type of EVENT_TYPES) {
      source.addEventListener(type, (ev) => {
        handle(ev, type);
      });
    }
    source.addEventListener("message", (ev) => {
      handle(ev, "");
    });

    source.onopen = () => {
      if (this.stopped || this.source !== source) return;
      this.retries = 0;
      this.setStatus("open");
    };

    source.onerror = () => {
      if (this.stopped || this.source !== source) return;
      if (source.readyState !== CLOSED) {
        // The browser is retrying on its own (and will send Last-Event-ID).
        this.setStatus("reconnecting");
        return;
      }
      source.close();
      this.source = null;
      if (this.retries >= this.opts.maxRetries) {
        this.setStatus("error");
        return;
      }
      const delay = Math.min(this.opts.baseDelayMs * 2 ** this.retries, 15_000);
      this.retries += 1;
      this.setStatus("reconnecting");
      this.timer = this.opts.setTimer(() => {
        this.timer = null;
        if (!this.stopped) this.connect();
      }, delay);
    };
  }
}
