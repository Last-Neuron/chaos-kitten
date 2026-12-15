import type { Confidence, Finding, ProfileSummary, Severity } from "../api/types";
import { displayPath, findingMcpTool } from "./mcp";
import { CONFIDENCE_RANK, SEVERITY_RANK } from "./severity";

export interface FindingFilter {
  severities: Severity[];
  confidences: Confidence[];
  categories: string[];
  q: string;
}

export const EMPTY_FINDING_FILTER: FindingFilter = { severities: [], confidences: [], categories: [], q: "" };

export function isFilterActive(filter: FindingFilter): boolean {
  return (
    filter.severities.length > 0 || filter.confidences.length > 0 || filter.categories.length > 0 || filter.q.trim() !== ""
  );
}

function haystack(f: Finding): string {
  const tool = findingMcpTool(f);
  return [
    f.title,
    f.endpoint ?? "",
    f.method ?? "",
    f.path ?? "",
    f.parameter ?? "",
    // The MCP tool (`read_file`) and its key path (`/mcp#tool.read_file`, what
    // the endpoints table filters by) also match reports that put the finding
    // on `POST /mcp` and named the tool only in the evidence.
    tool ?? "",
    tool ? `${displayPath(f.path) ?? ""}#tool.${tool}` : "",
    f.rule_id,
    f.category,
    f.description,
    f.payload ?? "",
    ...f.cwe,
    ...f.owasp,
    ...f.tags,
  ]
    .join("\u0000")
    .toLowerCase();
}

/**
 * Filter findings. Within a facet values are OR-ed, facets are AND-ed;
 * the free-text query matches every whitespace-separated term (AND).
 */
export function filterFindings(findings: readonly Finding[], filter: FindingFilter): Finding[] {
  const terms = filter.q.toLowerCase().split(/\s+/).filter(Boolean);
  return findings.filter((f) => {
    if (filter.severities.length && !filter.severities.includes(f.severity)) return false;
    if (filter.confidences.length && !filter.confidences.includes(f.confidence)) return false;
    if (filter.categories.length && !filter.categories.includes(f.category)) return false;
    if (terms.length) {
      const hay = haystack(f);
      if (!terms.every((t) => hay.includes(t))) return false;
    }
    return true;
  });
}

export type FindingSortKey = "severity" | "confidence" | "title" | "endpoint" | "category" | "detected_at";
export type SortDirection = "asc" | "desc";
export interface FindingSort {
  key: FindingSortKey;
  dir: SortDirection;
}

export const DEFAULT_FINDING_SORT: FindingSort = { key: "severity", dir: "desc" };

const collator = new Intl.Collator("en", { sensitivity: "base", numeric: true });

function compareBy(key: FindingSortKey, a: Finding, b: Finding): number {
  switch (key) {
    case "severity":
      return SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    case "confidence":
      return CONFIDENCE_RANK[a.confidence] - CONFIDENCE_RANK[b.confidence];
    case "title":
      return collator.compare(a.title, b.title);
    case "endpoint":
      return collator.compare(a.path ?? a.endpoint ?? "", b.path ?? b.endpoint ?? "") || collator.compare(a.method ?? "", b.method ?? "");
    case "category":
      return collator.compare(a.category, b.category);
    case "detected_at":
      return a.detected_at.localeCompare(b.detected_at);
  }
}

/**
 * Stable sort with sensible tie-breakers: severity → confidence → title,
 * so equal-severity findings show the most certain first.
 */
export function sortFindings(findings: readonly Finding[], sort: FindingSort): Finding[] {
  const sign = sort.dir === "asc" ? 1 : -1;
  return findings
    .map((f, i) => ({ f, i }))
    .sort((x, y) => {
      const primary = compareBy(sort.key, x.f, y.f) * sign;
      if (primary !== 0) return primary;
      const sev = SEVERITY_RANK[y.f.severity] - SEVERITY_RANK[x.f.severity];
      if (sev !== 0) return sev;
      const conf = CONFIDENCE_RANK[y.f.confidence] - CONFIDENCE_RANK[x.f.confidence];
      if (conf !== 0) return conf;
      return collator.compare(x.f.title, y.f.title) || x.i - y.i;
    })
    .map(({ f }) => f);
}

/** Facet counts for the filter chips (computed on the unfiltered list). */
export function facetCounts(findings: readonly Finding[]): {
  severity: Record<Severity, number>;
  confidence: Record<Confidence, number>;
  category: Record<string, number>;
} {
  const severity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const confidence: Record<Confidence, number> = { certain: 0, firm: 0, tentative: 0 };
  const category: Record<string, number> = {};
  for (const f of findings) {
    severity[f.severity] += 1;
    confidence[f.confidence] += 1;
    category[f.category] = (category[f.category] ?? 0) + 1;
  }
  return { severity, confidence, category };
}

export function toggle<T>(list: readonly T[], value: T): T[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value];
}

export interface ProfileFilter {
  q: string;
  category: string;
  /** "all" | "enabled" (default_enabled) | "optional" */
  availability: "all" | "enabled" | "optional";
}

export function filterProfiles(profiles: readonly ProfileSummary[], filter: ProfileFilter): ProfileSummary[] {
  const terms = filter.q.toLowerCase().split(/\s+/).filter(Boolean);
  return profiles.filter((p) => {
    if (filter.category && p.category !== filter.category) return false;
    if (filter.availability === "enabled" && !p.default_enabled) return false;
    if (filter.availability === "optional" && p.default_enabled) return false;
    if (terms.length) {
      const hay = [p.id, p.name, p.description, p.check, p.category, ...p.tags, ...p.cwe, ...p.owasp].join(" ").toLowerCase();
      if (!terms.every((t) => hay.includes(t))) return false;
    }
    return true;
  });
}

/** Group by category, preserving a stable category order. */
export function groupByCategory<T extends { category: string }>(items: readonly T[], order: readonly string[]): [string, T[]][] {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const list = groups.get(item.category) ?? [];
    list.push(item);
    groups.set(item.category, list);
  }
  const rank = (c: string) => {
    const i = order.indexOf(c);
    return i === -1 ? order.length : i;
  };
  return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0]));
}
