import { describe, expect, it } from "vitest";

import { wireFinding } from "./mock/builders";
import { makeEvent, makeFinding, makeStats } from "../test/fixtures";
import type { ApiError } from "./errors";
import { createSseParser, formatSseEvent, parseScanEventData, ScanEventStream, type SseMessage, type StreamStatus } from "./sse";
import type { Finding, ScanEvent } from "./types";

function collect() {
  const messages: SseMessage[] = [];
  const parser = createSseParser((m) => messages.push(m));
  return { messages, parser };
}

describe("createSseParser", () => {
  it("parses the server wire format", () => {
    const { messages, parser } = collect();
    parser.push('id: 7\nevent: phase.started\ndata: {"phase":"attack"}\n\n');
    expect(messages).toEqual([{ id: "7", event: "phase.started", data: '{"phase":"attack"}' }]);
  });

  it("reassembles events split at arbitrary chunk boundaries", () => {
    const { messages, parser } = collect();
    const wire = 'id: 1\nevent: log\ndata: {"a":1}\n\nid: 2\nevent: log\ndata: {"b":2}\n\n';
    for (const ch of wire) parser.push(ch);
    expect(messages.map((m) => [m.id, m.data])).toEqual([
      ["1", '{"a":1}'],
      ["2", '{"b":2}'],
    ]);
  });

  it("accepts CRLF and bare CR line endings, including a CRLF split across chunks", () => {
    const { messages, parser } = collect();
    parser.push("data: one\r");
    parser.push("\n\r\n");
    parser.push("data: two\r\rdata: three\n\n");
    expect(messages.map((m) => m.data)).toEqual(["one", "two", "three"]);
  });

  it("ignores comments/heartbeats and unknown fields; joins multi-line data", () => {
    const { messages, parser } = collect();
    parser.push(": keep-alive\n\nfoo: bar\ndata: line 1\ndata:line 2\n\n");
    expect(messages).toEqual([{ event: "message", data: "line 1\nline 2", id: "" }]);
  });

  it("reports retry: as soon as it is parsed, even without data (the server preamble)", () => {
    const retries: number[] = [];
    const messages: SseMessage[] = [];
    const parser = createSseParser((m) => messages.push(m), { onRetry: (ms) => retries.push(ms) });
    parser.push(": connected to the chaos-kitten event stream\nretry: 3000\n\n");
    expect(retries).toEqual([3000]);
    expect(messages).toEqual([]);
  });

  it("keeps the last event id across events and parses retry", () => {
    const { messages, parser } = collect();
    parser.push("id: 5\nretry: 1500\ndata: a\n\ndata: b\n\nretry: soon\ndata: c\n\n");
    expect(messages).toEqual([
      { event: "message", data: "a", id: "5", retry: 1500 },
      { event: "message", data: "b", id: "5" },
      { event: "message", data: "c", id: "5" },
    ]);
  });

  it("drops an incomplete trailing event on end()", () => {
    const { messages, parser } = collect();
    parser.push("data: partial\n");
    parser.end();
    parser.push("\n");
    expect(messages).toEqual([]);
  });

  it("round-trips formatSseEvent output", () => {
    const { messages, parser } = collect();
    const event = makeEvent("log", 3, { level: "info", message: "Purring along" });
    parser.push(formatSseEvent(event));
    expect(messages).toHaveLength(1);
    expect(messages[0]?.event).toBe("log");
    expect(parseScanEventData(messages[0]?.data ?? "")).toEqual(event);
  });
});

describe("parseScanEventData", () => {
  it("returns null for malformed payloads instead of throwing", () => {
    expect(parseScanEventData("not json")).toBeNull();
    expect(parseScanEventData("[1,2]")).toBeNull();
    expect(parseScanEventData(JSON.stringify({ seq: 1, type: "mystery", data: {} }))).toBeNull();
    expect(parseScanEventData(JSON.stringify({ type: "log", data: {} }))).toBeNull();
  });

  it("falls back to the SSE event name and Last-Event-ID", () => {
    const parsed = parseScanEventData(JSON.stringify({ data: { level: "info", message: "hi" } }), "12", "log");
    expect(parsed).toMatchObject({ seq: 12, type: "log", data: { message: "hi" } });
  });

  it("gives streamed findings (sent without exchanges/baseline) the full evidence shape", () => {
    const full = makeFinding();
    const wire = { seq: 4, scan_id: "s1", type: "finding", ts: "2026-12-13T10:00:00Z", data: wireFinding(full) };
    expect(JSON.stringify(wire)).not.toContain("exchanges");
    const parsed = parseScanEventData(JSON.stringify(wire));
    expect(parsed?.type).toBe("finding");
    const finding = parsed?.data as Finding;
    expect(finding.evidence).toEqual({ summary: full.evidence.summary, matched: full.evidence.matched, exchanges: [], baseline: null });
    expect(finding.id).toBe(full.id);
  });

  it("drops finding events without an id", () => {
    const raw = JSON.stringify({ seq: 1, type: "finding", data: { title: "?" } });
    expect(parseScanEventData(raw)).toBeNull();
  });
});

// ---------------------------------------------------------------- stream

const encoder = new TextEncoder();

/** A response body the test writes to chunk by chunk. */
function sseResponse(init: { status?: number; contentType?: string } = {}) {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
    cancel() {
      cancelled = true;
    },
  });
  const response = new Response(body, {
    status: init.status ?? 200,
    headers: { "Content-Type": init.contentType ?? "text/event-stream; charset=utf-8" },
  });
  return {
    response,
    push: (text: string) => {
      controller.enqueue(encoder.encode(text));
    },
    send: (event: ScanEvent) => {
      controller.enqueue(encoder.encode(formatSseEvent(event)));
    },
    end: () => {
      controller.close();
    },
    fail: () => {
      controller.error(new TypeError("network error"));
    },
    get cancelled() {
      return cancelled;
    },
  };
}

type Responder = () => Response | Promise<Response>;

function harness(opts: { maxRetries?: number; token?: string | null } = {}) {
  const requests: { url: string; headers: Headers; signal: AbortSignal | null | undefined }[] = [];
  const queue: Responder[] = [];
  const events: ScanEvent[] = [];
  const statuses: StreamStatus[] = [];
  const timers: { fn: () => void; ms: number }[] = [];
  const unauthorized: ApiError[] = [];
  const errors: ApiError[] = [];
  const token = opts.token === undefined ? "purr-secret" : opts.token;
  const stream = new ScanEventStream({
    url: "/api/v1/scans/s1/events",
    fetch: (url, init) => {
      requests.push({ url, headers: new Headers(init?.headers), signal: init?.signal });
      const next = queue.shift();
      if (!next) return Promise.reject(new TypeError("Failed to fetch"));
      return Promise.resolve(next());
    },
    headers: (): Record<string, string> => (token ? { Authorization: `Bearer ${token}` } : {}),
    onEvent: (e) => events.push(e),
    onStatus: (s) => statuses.push(s),
    onUnauthorized: (e) => unauthorized.push(e),
    onError: (e) => errors.push(e),
    setTimer: (fn, ms) => {
      timers.push({ fn, ms });
      return timers.length;
    },
    clearTimer: () => undefined,
    ...(opts.maxRetries !== undefined ? { maxRetries: opts.maxRetries } : {}),
  });
  return { stream, requests, queue, events, statuses, timers, unauthorized, errors };
}

/** Let pending fetch()/read() promises settle. */
async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) await new Promise((resolve) => setTimeout(resolve, 0));
}

const log = (seq: number) => makeEvent("log", seq, { level: "info", message: `event ${String(seq)}` });
const finished = (seq: number) => makeEvent("scan.finished", seq, { status: "completed", stats: makeStats({ findings: 1 }) });

describe("ScanEventStream (fetch)", () => {
  it("sends the token in the Authorization header, never in the URL", async () => {
    const h = harness();
    const body = sseResponse();
    h.queue.push(() => body.response);
    h.stream.start();
    await flush();
    expect(h.requests).toHaveLength(1);
    const [request] = h.requests;
    expect(request?.url).toBe("/api/v1/scans/s1/events");
    expect(request?.url).not.toContain("token");
    expect(request?.headers.get("Authorization")).toBe("Bearer purr-secret");
    expect(request?.headers.get("Accept")).toBe("text/event-stream");
    expect(request?.headers.has("Last-Event-ID")).toBe(false);
    expect(h.statuses).toEqual(["connecting", "open"]);
    h.stream.close();
  });

  it("delivers events in order (split across chunks) and drops replayed duplicates", async () => {
    const h = harness();
    const body = sseResponse();
    h.queue.push(() => body.response);
    h.stream.start();
    await flush();
    body.push(": connected\nretry: 3000\n\n");
    const wire = [1, 2, 2, 1, 3].map((seq) => formatSseEvent(log(seq))).join("");
    body.push(wire.slice(0, 17));
    body.push(wire.slice(17));
    await flush();
    expect(h.events.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(h.stream.lastSequence).toBe(3);
    h.stream.close();
  });

  it("stops for good after scan.finished", async () => {
    const h = harness();
    const body = sseResponse();
    h.queue.push(() => body.response);
    h.stream.start();
    await flush();
    body.send(makeEvent("finding", 1, makeFinding()));
    body.send(finished(2));
    body.send(log(3));
    await flush();
    expect(h.events.map((e) => e.type)).toEqual(["finding", "scan.finished"]);
    expect(h.statuses.at(-1)).toBe("closed");
    expect(body.cancelled).toBe(true);
    expect(h.timers).toHaveLength(0);
    expect(h.requests[0]?.signal?.aborted).toBe(true);
  });

  it("reconnects after a clean end with Last-Event-ID and the server's retry delay", async () => {
    const h = harness();
    const first = sseResponse();
    const second = sseResponse();
    h.queue.push(() => first.response, () => second.response);
    h.stream.start();
    await flush();
    first.push("retry: 1500\n\n");
    first.send(log(1));
    first.send(log(2));
    first.end();
    await flush();
    expect(h.timers.map((t) => t.ms)).toEqual([1500]);
    expect(h.statuses.at(-1)).toBe("reconnecting");
    h.timers[0]?.fn();
    await flush();
    expect(h.requests[1]?.headers.get("Last-Event-ID")).toBe("2");
    expect(h.requests[1]?.headers.get("Authorization")).toBe("Bearer purr-secret");
    second.send(log(2));
    second.send(log(3));
    second.send(finished(4));
    await flush();
    expect(h.events.map((e) => e.seq)).toEqual([1, 2, 3, 4]);
    expect(h.statuses.at(-1)).toBe("closed");
  });

  it("treats 204 No Content as the end of a finished scan", async () => {
    const h = harness();
    h.queue.push(() => new Response(null, { status: 204 }));
    h.stream.start();
    await flush();
    expect(h.statuses.at(-1)).toBe("closed");
    expect(h.timers).toHaveLength(0);
    expect(h.errors).toEqual([]);
  });

  it("reports 401 through onUnauthorized and does not retry", async () => {
    const h = harness();
    h.queue.push(() => Response.json({ error: { code: "unauthorized", message: "A valid API token is required." } }, { status: 401 }));
    h.stream.start();
    await flush();
    expect(h.unauthorized).toHaveLength(1);
    expect(h.unauthorized[0]?.message).toBe("A valid API token is required.");
    expect(h.statuses.at(-1)).toBe("error");
    expect(h.timers).toHaveLength(0);
  });

  it("does not retry a 404 (unknown scan)", async () => {
    const h = harness();
    h.queue.push(() => Response.json({ error: { code: "not_found", message: "No scan with id 's1'." } }, { status: 404 }));
    h.stream.start();
    await flush();
    expect(h.errors[0]?.isNotFound).toBe(true);
    expect(h.statuses.at(-1)).toBe("error");
    expect(h.timers).toHaveLength(0);
  });

  it("backs off exponentially on 5xx and network errors, and resets after progress", async () => {
    const h = harness();
    const ok = sseResponse();
    h.queue.push(
      () => new Response("bad gateway", { status: 502 }),
      () => {
        throw new TypeError("Failed to fetch");
      },
      () => ok.response,
    );
    h.stream.start();
    await flush();
    expect(h.timers.map((t) => t.ms)).toEqual([1000]);
    h.timers[0]?.fn();
    await flush();
    expect(h.timers.map((t) => t.ms)).toEqual([1000, 2000]);
    h.timers[1]?.fn();
    await flush();
    ok.send(log(1));
    ok.fail(); // the connection drops mid-stream
    await flush();
    // New events arrived, so the backoff starts over.
    expect(h.timers.at(-1)?.ms).toBe(1000);
    expect(h.events.map((e) => e.seq)).toEqual([1]);
  });

  it("gives up after maxRetries attempts in a row without new events", async () => {
    const h = harness({ maxRetries: 2 });
    h.stream.start(); // every fetch rejects (empty queue)
    await flush();
    for (let i = 0; i < 2; i++) {
      h.timers.at(-1)?.fn();
      await flush();
    }
    expect(h.requests).toHaveLength(3);
    expect(h.timers).toHaveLength(2);
    expect(h.statuses.at(-1)).toBe("error");
    expect(h.errors[0]?.isNetwork).toBe(true);
  });

  it("counts a stream that ends without new events as a failure", async () => {
    const h = harness();
    const empty = sseResponse();
    h.queue.push(() => empty.response);
    h.stream.start();
    await flush();
    empty.push(": keep-alive\n\n");
    empty.end();
    await flush();
    expect(h.timers.map((t) => t.ms)).toEqual([1000]);
  });

  it("retries when the response is not an event stream (e.g. a proxy error page)", async () => {
    const h = harness();
    h.queue.push(() => new Response("<html>oops</html>", { status: 200, headers: { "Content-Type": "text/html" } }));
    h.stream.start();
    await flush();
    expect(h.events).toEqual([]);
    expect(h.timers.map((t) => t.ms)).toEqual([1000]);
  });

  it("close() aborts the request and ignores anything that arrives later", async () => {
    const h = harness({ token: null });
    const body = sseResponse();
    h.queue.push(() => body.response);
    h.stream.start();
    await flush();
    expect(h.requests[0]?.headers.has("Authorization")).toBe(false);
    h.stream.close();
    expect(h.requests[0]?.signal?.aborted).toBe(true);
    try {
      body.send(log(1));
    } catch {
      /* the body may already be cancelled */
    }
    await flush();
    expect(h.events).toEqual([]);
    expect(h.timers).toHaveLength(0);
  });
});
