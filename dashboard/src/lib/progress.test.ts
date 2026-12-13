import { describe, expect, it } from "vitest";

import type { ScanEvent } from "../api/types";
import { makeEvent, makeFinding, makeStats } from "../test/fixtures";
import { describeEvent, filterActivity } from "./events";
import { currentPhaseState, initialLiveState, liveReducer, mergeFindings, overallProgress } from "./progress";

const fold = (events: ScanEvent[]) => events.reduce(liveReducer, initialLiveState());

describe("liveReducer", () => {
  it("tracks phases, progress, requests and findings", () => {
    const finding = makeFinding();
    const state = fold([
      makeEvent("scan.started", 1, { target: "http://localhost:5000", endpoints: 20, profiles: 21 }),
      makeEvent("phase.started", 2, { phase: "discovery", total: null }),
      makeEvent("phase.finished", 3, { phase: "discovery", duration_s: 0.6 }),
      makeEvent("phase.started", 4, { phase: "active", total: 400 }),
      makeEvent("phase.progress", 5, { phase: "active", done: 100, total: 400, requests: 180 }),
      makeEvent("finding", 6, finding),
      makeEvent("finding", 7, finding),
    ]);
    expect(state.started?.endpoints).toBe(20);
    expect(state.currentPhase).toBe("active");
    expect(state.requests).toBe(180);
    expect(state.findings).toEqual([finding]);
    expect(state.phases.find((p) => p.name === "discovery")).toMatchObject({ status: "done", durationS: 0.6 });
    expect(currentPhaseState(state)).toMatchObject({ name: "active", status: "running", done: 100, total: 400 });
    const progress = overallProgress(state);
    expect(progress).toBeGreaterThan(0);
    expect(progress).toBeLessThan(1);
  });

  it("ignores replayed events (seq <= lastSeq)", () => {
    const once = fold([makeEvent("log", 1, { level: "info", message: "a" }), makeEvent("log", 2, { level: "info", message: "b" })]);
    const again = liveReducer(once, makeEvent("log", 2, { level: "info", message: "b" }));
    expect(again).toBe(once);
    expect(again.events).toHaveLength(2);
  });

  it("marks a running phase done when the next one starts (missed phase.finished)", () => {
    const state = fold([
      makeEvent("phase.started", 1, { phase: "baseline", total: 10 }),
      makeEvent("phase.started", 2, { phase: "planning", total: null }),
    ]);
    expect(state.phases.find((p) => p.name === "baseline")?.status).toBe("done");
    expect(state.currentPhase).toBe("planning");
  });

  it("inserts optional phases before finalize and records phase errors", () => {
    const state = fold([
      makeEvent("phase.started", 1, { phase: "fuzz", total: 50 }),
      makeEvent("phase.finished", 2, { phase: "fuzz", duration_s: 3, error: "budget exhausted" }),
    ]);
    const names = state.phases.map((p) => p.name);
    expect(names.indexOf("fuzz")).toBe(names.indexOf("finalize") - 1);
    expect(state.phases.find((p) => p.name === "fuzz")).toMatchObject({ status: "error", error: "budget exhausted" });
  });

  it("is complete after scan.finished", () => {
    const state = fold([makeEvent("scan.finished", 1, { status: "completed", stats: makeStats({ requests_sent: 512 }) })]);
    expect(overallProgress(state)).toBe(1);
    expect(state.requests).toBe(512);
    expect(state.finished?.status).toBe("completed");
  });

  it("mergeFindings prefers stored (full) findings but keeps live-only ones", () => {
    const liveA = makeFinding({ title: "live copy" });
    const storedA = makeFinding({ title: "stored copy" });
    const liveB = makeFinding({ rule_id: "xss.reflected", path: "/api/greet" });
    expect(mergeFindings([storedA], [liveA, liveB]).map((f) => f.title)).toEqual(["stored copy", liveB.title]);
  });
});

describe("describeEvent / filterActivity", () => {
  const items = [
    makeEvent("scan.started", 1, { target: "http://localhost:5000", endpoints: 20, profiles: ["a", "b"] }),
    makeEvent("phase.progress", 2, { phase: "active", done: 10, total: 100, requests: 25 }),
    makeEvent("finding", 3, makeFinding()),
    makeEvent("log", 4, { level: "warning", message: "Rate limited (429); backing off" }),
    makeEvent("log", 5, { level: "debug", message: "noise" }),
    makeEvent("scan.finished", 6, { status: "failed", stats: makeStats() }),
  ].map(describeEvent);

  it("writes human-readable lines", () => {
    expect(items[0]).toMatchObject({ kind: "phase", message: "Scan started against http://localhost:5000", detail: "20 endpoints · 2 profiles" });
    expect(items[1]?.message).toMatch(/: 10\/100 · 25 requests sent$/);
    expect(items[2]).toMatchObject({ kind: "finding", severity: "critical", detail: "POST /api/login" });
    expect(items[5]).toMatchObject({ kind: "error", message: "Scan failed" });
  });

  it("filters by kind and hides progress ticks and debug noise", () => {
    expect(filterActivity(items, "all", false).map((i) => i.seq)).toEqual([1, 3, 4, 6]);
    expect(filterActivity(items, "all", true).map((i) => i.seq)).toEqual([1, 2, 3, 4, 6]);
    expect(filterActivity(items, "findings", true).map((i) => i.seq)).toEqual([3]);
    expect(filterActivity(items, "problems", true).map((i) => i.seq)).toEqual([4, 6]);
  });
});
