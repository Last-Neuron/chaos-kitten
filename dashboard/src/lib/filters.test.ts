import { describe, expect, it } from "vitest";

import type { ProfileSummary } from "../api/types";
import { makeFinding } from "../test/fixtures";
import {
  EMPTY_FINDING_FILTER,
  facetCounts,
  filterFindings,
  filterProfiles,
  groupByCategory,
  isFilterActive,
  sortFindings,
  toggle,
} from "./filters";

const sqli = makeFinding();
const xss = makeFinding({
  rule_id: "xss.reflected",
  title: "Reflected XSS in GET /api/greet (name)",
  category: "xss",
  severity: "high",
  confidence: "firm",
  method: "GET",
  path: "/api/greet",
  parameter: "name",
  location: "query",
  cwe: ["CWE-79"],
  tags: ["xss"],
});
const bola = makeFinding({
  rule_id: "bola.cross_user",
  title: "BOLA: any user can read other users' profiles",
  category: "access-control",
  severity: "high",
  confidence: "certain",
  method: "GET",
  path: "/api/users/{id}",
  parameter: "id",
  location: "path",
  cwe: ["CWE-639"],
});
const headers = makeFinding({
  rule_id: "headers.missing",
  title: "Missing security headers",
  category: "misconfiguration",
  severity: "low",
  confidence: "tentative",
  method: null,
  path: null,
  parameter: null,
  location: null,
  cwe: ["CWE-693"],
});
const all = [headers, xss, sqli, bola];

describe("filterFindings", () => {
  it("returns everything for the empty filter", () => {
    expect(isFilterActive(EMPTY_FINDING_FILTER)).toBe(false);
    expect(filterFindings(all, EMPTY_FINDING_FILTER)).toEqual(all);
  });

  it("ORs values within a facet and ANDs across facets", () => {
    const filter = { ...EMPTY_FINDING_FILTER, severities: ["critical" as const, "high" as const], confidences: ["certain" as const] };
    expect(isFilterActive(filter)).toBe(true);
    expect(filterFindings(all, filter)).toEqual([sqli, bola]);
  });

  it("matches every search term across title, endpoint, parameter and CWE", () => {
    const search = (q: string) => filterFindings(all, { ...EMPTY_FINDING_FILTER, q }).map((f) => f.rule_id);
    expect(search("cwe-79")).toEqual(["xss.reflected"]);
    expect(search("GET users")).toEqual(["bola.cross_user"]);
    expect(search("  /api/LOGIN  ")).toEqual(["sqli.error"]);
    expect(search("login xss")).toEqual([]);
  });

  it("filters by category", () => {
    expect(filterFindings(all, { ...EMPTY_FINDING_FILTER, categories: ["xss"] })).toEqual([xss]);
  });
});

describe("sortFindings", () => {
  it("sorts by severity desc, breaking ties by confidence then title", () => {
    expect(sortFindings(all, { key: "severity", dir: "desc" }).map((f) => f.rule_id)).toEqual([
      "sqli.error",
      "bola.cross_user",
      "xss.reflected",
      "headers.missing",
    ]);
  });

  it("reverses for ascending order", () => {
    expect(sortFindings(all, { key: "severity", dir: "asc" })[0]).toBe(headers);
  });

  it("sorts by endpoint path with findings without one first", () => {
    expect(sortFindings(all, { key: "endpoint", dir: "asc" }).map((f) => f.path)).toEqual([
      null,
      "/api/greet",
      "/api/login",
      "/api/users/{id}",
    ]);
  });

  it("does not mutate its input", () => {
    const copy = [...all];
    sortFindings(all, { key: "title", dir: "asc" });
    expect(all).toEqual(copy);
  });
});

describe("facets and helpers", () => {
  it("counts every facet", () => {
    const counts = facetCounts(all);
    expect(counts.severity).toEqual({ critical: 1, high: 2, medium: 0, low: 1, info: 0 });
    expect(counts.confidence).toEqual({ certain: 2, firm: 1, tentative: 1 });
    expect(counts.category).toEqual({ injection: 1, xss: 1, "access-control": 1, misconfiguration: 1 });
  });

  it("toggles values in and out", () => {
    expect(toggle(["a"], "b")).toEqual(["a", "b"]);
    expect(toggle(["a", "b"], "a")).toEqual(["b"]);
  });
});

function profile(overrides: Partial<Omit<ProfileSummary, "category">> & { category?: string }): ProfileSummary {
  return {
    id: "sql-injection",
    name: "SQL Injection",
    description: "Error and boolean based SQL injection",
    category: "injection",
    severity: "critical",
    check: "sqli",
    tags: ["sqli"],
    cwe: ["CWE-89"],
    owasp: [],
    default_enabled: true,
    experimental: false,
    payload_count: 11,
    ...overrides,
  } as ProfileSummary;
}

describe("profiles", () => {
  const profiles = [
    profile({}),
    profile({ id: "xss-reflected", name: "Reflected XSS", category: "xss", check: "xss", tags: [], cwe: ["CWE-79"] }),
    profile({ id: "race", name: "Race conditions", category: "business-logic", check: "race", tags: [], cwe: [], default_enabled: false }),
  ];

  it("filters by search, category and availability", () => {
    const ids = (f: Parameters<typeof filterProfiles>[1]) => filterProfiles(profiles, f).map((p) => p.id);
    expect(ids({ q: "", category: "", availability: "all" })).toHaveLength(3);
    expect(ids({ q: "cwe-79", category: "", availability: "all" })).toEqual(["xss-reflected"]);
    expect(ids({ q: "", category: "injection", availability: "all" })).toEqual(["sql-injection"]);
    expect(ids({ q: "", category: "", availability: "optional" })).toEqual(["race"]);
    expect(ids({ q: "", category: "", availability: "enabled" })).toEqual(["sql-injection", "xss-reflected"]);
  });

  it("groups by category in the given order, unknown categories last", () => {
    const groups = groupByCategory([...profiles, profile({ id: "zzz", category: "zebra" })], ["xss", "injection"]);
    expect(groups.map(([c, items]) => [c, items.length])).toEqual([
      ["xss", 1],
      ["injection", 1],
      ["business-logic", 1],
      ["zebra", 1],
    ]);
  });
});
