import type { Confidence, ScanStatus, Severity } from "../api/types";

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
export const CONFIDENCE_RANK: Record<Confidence, number> = { tentative: 0, firm: 1, certain: 2 };

export interface SeverityMeta {
  label: string;
  /** CSS colour (theme variable) for marks; text always uses text tokens. */
  color: string;
  /** Tailwind classes for the chip: Critical is solid, the rest are tinted. */
  chip: string;
  dot: string;
  description: string;
}

export const SEVERITY_META: Record<Severity, SeverityMeta> = {
  critical: {
    label: "Critical",
    color: "var(--sev-critical)",
    chip: "bg-sev-critical-bg text-sev-critical-fg",
    dot: "bg-sev-critical",
    description: "Exploitable now with severe impact (RCE, auth bypass, full data access).",
  },
  high: {
    label: "High",
    color: "var(--sev-high)",
    chip: "bg-sev-high-bg text-sev-high-fg",
    dot: "bg-sev-high",
    description: "Serious weakness that exposes data or privileges.",
  },
  medium: {
    label: "Medium",
    color: "var(--sev-medium)",
    chip: "bg-sev-medium-bg text-sev-medium-fg",
    dot: "bg-sev-medium",
    description: "Real risk that usually needs another weakness or user interaction.",
  },
  low: {
    label: "Low",
    color: "var(--sev-low)",
    chip: "bg-sev-low-bg text-sev-low-fg",
    dot: "bg-sev-low",
    description: "Hardening issue with limited direct impact.",
  },
  info: {
    label: "Info",
    color: "var(--sev-info)",
    chip: "bg-sev-info-bg text-sev-info-fg",
    dot: "bg-sev-info",
    description: "Observation worth knowing; not a vulnerability by itself.",
  },
};

export const CONFIDENCE_META: Record<Confidence, { label: string; description: string; bars: number }> = {
  certain: { label: "Certain", description: "Demonstrated: canary executed, file read or privileged change persisted.", bars: 3 },
  firm: { label: "Firm", description: "Strong evidence compared against a benign baseline.", bars: 2 },
  tentative: { label: "Tentative", description: "Heuristic signal — verify manually.", bars: 1 },
};

export type StatusTone = "brand" | "success" | "warning" | "danger" | "neutral";

export const STATUS_META: Record<ScanStatus, { label: string; tone: StatusTone; description: string }> = {
  pending: { label: "Pending", tone: "neutral", description: "Queued — the kitten is stretching." },
  running: { label: "Running", tone: "brand", description: "Scan in progress." },
  completed: { label: "Completed", tone: "success", description: "Ran to the end." },
  incomplete: { label: "Incomplete", tone: "warning", description: "Ended early (request budget, time limit or a phase error)." },
  failed: { label: "Failed", tone: "danger", description: "Could not run (spec, auth or connectivity problem)." },
  cancelled: { label: "Cancelled", tone: "neutral", description: "Stopped by a user." },
};

export function totalFindings(bySeverity: Partial<Record<Severity, number>>): number {
  return SEVERITY_ORDER.reduce((sum, s) => sum + (bySeverity[s] ?? 0), 0);
}

export const CATEGORY_LABELS: Record<string, string> = {
  injection: "Injection",
  xss: "Cross-site scripting",
  "access-control": "Access control",
  authentication: "Authentication",
  "data-exposure": "Data exposure",
  misconfiguration: "Misconfiguration",
  "business-logic": "Business logic",
  ssrf: "SSRF & redirects",
  "file-handling": "File handling",
  cryptography: "Cryptography",
  "resource-consumption": "Resource consumption",
  other: "Other",
  // Finding categories of the agentic checks (`reporting/taxonomy.py::category_label`).
  mcp: "MCP",
  llm: "LLM",
  agent: "Agent files",
};

export function categoryLabel(category: string): string {
  const key = category.trim();
  if (!key) return "Uncategorized";
  return CATEGORY_LABELS[key] ?? CATEGORY_LABELS[key.toLowerCase()] ?? key.replace(/[-_]/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}
