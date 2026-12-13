import { describe, expect, it } from "vitest";

import { makeEvent, makeFinding, makeStats } from "../test/fixtures";
import {
  createSseParser,
  formatSseEvent,
  parseScanEventData,
  ScanEventStream,
  type EventSourceLike,
  type SseMessage,
  type StreamStatus,
} from "./sse";
import type { ScanEvent } from "./types";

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
});

// ---------------------------------------------------------------- stream

class FakeSource implements EventSourceLike {
  readyState = 0;
  onopen: EventSourceLike["onopen"] = null;
  onerror: EventSourceLike["onerror"] = null;
  closed = false;
  private readonly listeners = new Map<string, ((ev: MessageEvent<string>) => void)[]>();

  readonly url: string;

  constructor(url: string) {
    this.url = url;
  }

  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }

  close(): void {
    this.closed = true;
    this.readyState = 2;
  }

  open(): void {
    this.readyState = 1;
    this.onopen?.call(this, new Event("open"));
  }

  emit(event: ScanEvent): void {
    const ev = new MessageEvent<string>(event.type, { data: JSON.stringify(event), lastEventId: String(event.seq) });
    for (const listener of this.listeners.get(event.type) ?? []) listener(ev);
  }

  fail(readyState: number): void {
    this.readyState = readyState;
    this.onerror?.call(this, new Event("error"));
  }
}

function harness(opts: { maxRetries?: number } = {}) {
  const sources: FakeSource[] = [];
  const events: ScanEvent[] = [];
  const statuses: StreamStatus[] = [];
  const timers: { fn: () => void; ms: number }[] = [];
  const stream = new ScanEventStream({
    url: (after) => `/api/v1/scans/s1/events${after === null ? "" : `?after=${String(after)}`}`,
    factory: (url) => {
      const source = new FakeSource(url);
      sources.push(source);
      return source;
    },
    onEvent: (e) => events.push(e),
    onStatus: (s) => statuses.push(s),
    setTimer: (fn, ms) => {
      timers.push({ fn, ms });
      return timers.length;
    },
    clearTimer: () => undefined,
    ...opts,
  }).start();
  const latest = () => {
    const source = sources.at(-1);
    if (!source) throw new Error("no source");
    return source;
  };
  return { stream, sources, events, statuses, timers, latest };
}

const log = (seq: number) => makeEvent("log", seq, { level: "info", message: `event ${String(seq)}` });

describe("ScanEventStream", () => {
  it("delivers events in order and drops replayed duplicates", () => {
    const h = harness();
    h.latest().open();
    for (const seq of [1, 2, 2, 1, 3]) h.latest().emit(log(seq));
    expect(h.events.map((e) => e.seq)).toEqual([1, 2, 3]);
    expect(h.stream.lastSequence).toBe(3);
    expect(h.statuses).toEqual(["connecting", "open"]);
  });

  it("closes itself after scan.finished so EventSource does not reconnect forever", () => {
    const h = harness();
    h.latest().open();
    h.latest().emit(makeEvent("finding", 1, makeFinding()));
    h.latest().emit(makeEvent("scan.finished", 2, { status: "completed", stats: makeStats({ findings: 1 }) }));
    h.latest().emit(log(3));
    expect(h.events.map((e) => e.type)).toEqual(["finding", "scan.finished"]);
    expect(h.latest().closed).toBe(true);
    expect(h.statuses.at(-1)).toBe("closed");
  });

  it("lets the browser retry while readyState is CONNECTING", () => {
    const h = harness();
    h.latest().open();
    h.latest().fail(0);
    expect(h.sources).toHaveLength(1);
    expect(h.timers).toHaveLength(0);
    expect(h.statuses.at(-1)).toBe("reconnecting");
  });

  it("reconnects with ?after=<last seq> and exponential backoff once the browser gives up", () => {
    const h = harness();
    h.latest().open();
    h.latest().emit(log(1));
    h.latest().emit(log(2));
    h.latest().fail(2);
    expect(h.timers.map((t) => t.ms)).toEqual([1000]);
    h.timers[0]?.fn();
    expect(h.sources).toHaveLength(2);
    expect(h.latest().url).toBe("/api/v1/scans/s1/events?after=2");

    h.latest().fail(2);
    expect(h.timers.map((t) => t.ms)).toEqual([1000, 2000]);
    h.timers[1]?.fn();
    h.latest().open();
    h.latest().emit(log(2));
    h.latest().emit(log(3));
    expect(h.events.map((e) => e.seq)).toEqual([1, 2, 3]);

    // A successful open resets the backoff.
    h.latest().fail(2);
    expect(h.timers.at(-1)?.ms).toBe(1000);
  });

  it("gives up after maxRetries and reports an error", () => {
    const h = harness({ maxRetries: 2 });
    for (let i = 0; i < 2; i++) {
      h.latest().fail(2);
      h.timers.at(-1)?.fn();
    }
    h.latest().fail(2);
    expect(h.timers).toHaveLength(2);
    expect(h.sources).toHaveLength(3);
    expect(h.statuses.at(-1)).toBe("error");
  });

  it("ignores events from a source after close()", () => {
    const h = harness();
    const source = h.latest();
    source.open();
    h.stream.close();
    source.emit(log(1));
    expect(h.events).toEqual([]);
    expect(source.closed).toBe(true);
  });
});
