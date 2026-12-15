import { describe, expect, it } from "vitest";

import { FAILURE_KINDS, type FailureKind, type ScanResult } from "../api/types";
import { scanProblem } from "./scans";

type Problem = Pick<ScanResult, "status" | "errors" | "failure">;

describe("scanProblem", () => {
  it("is null without errors", () => {
    expect(scanProblem({ status: "completed", errors: [], failure: null })).toBeNull();
  });

  it("explains every failure kind the server can send", () => {
    for (const kind of FAILURE_KINDS) {
      const problem = scanProblem({ status: "failed", errors: ["boom"], failure: kind });
      expect(problem?.title).toBeTruthy();
      expect(problem?.hint).toBeTruthy();
    }
    expect(scanProblem({ status: "failed", errors: ["x"], failure: "auth" })?.title).toBe("Authentication failed");
  });

  it("falls back for results stored without a failure kind", () => {
    const old: Problem = { status: "failed", errors: ["no API specification found"], failure: null };
    expect(scanProblem(old)?.title).toBe("The scan could not finish");
  });

  it("words cancelled and incomplete scans differently", () => {
    expect(scanProblem({ status: "cancelled", errors: ["stopped"], failure: null })?.title).toBe("The scan was cancelled");
    expect(scanProblem({ status: "incomplete", errors: ["budget"], failure: null })?.title).toBe("The scan ended early");
  });

  it("only accepts the kinds of chaos_kitten/models/scan.py", () => {
    const kinds: readonly FailureKind[] = FAILURE_KINDS;
    expect([...kinds].sort()).toEqual(["auth", "config", "internal", "no_endpoints", "spec", "target_unreachable"]);
  });
});
