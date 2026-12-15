import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import type { ReactNode } from "react";

import type { Finding } from "../../api/types";
import { cn } from "../../lib/cn";
import type { FindingSort, FindingSortKey } from "../../lib/filters";
import { displayPath, findingMcp, findingMcpTool, isMcpFinding, mcpArgumentName } from "../../lib/mcp";
import { categoryLabel } from "../../lib/severity";
import { ConfidenceBadge } from "../ui/ConfidenceBadge";
import { EndpointLabel } from "../ui/McpBadge";
import { SeverityBadge } from "../ui/SeverityBadge";

function SortHeader({
  label,
  sortKey,
  sort,
  onSort,
  className,
}: {
  label: ReactNode;
  sortKey: FindingSortKey;
  sort: FindingSort;
  onSort: (sort: FindingSort) => void;
  className?: string;
}) {
  const active = sort.key === sortKey;
  const Icon = active ? (sort.dir === "asc" ? ArrowUp : ArrowDown) : ChevronsUpDown;
  return (
    <th scope="col" aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"} className={cn("px-3 py-2.5 font-medium", className)}>
      <button
        type="button"
        onClick={() => {
          // Severity/confidence start high→low; text columns A→Z.
          const firstDir = sortKey === "severity" || sortKey === "confidence" || sortKey === "detected_at" ? "desc" : "asc";
          onSort({ key: sortKey, dir: active ? (sort.dir === "asc" ? "desc" : "asc") : firstDir });
        }}
        className={cn("-mx-1 inline-flex items-center gap-1 rounded px-1 hover:text-fg", active && "text-fg")}
      >
        {label}
        <Icon className={cn("size-3.5", !active && "opacity-50")} aria-hidden />
      </button>
    </th>
  );
}

/** Where a finding is: method + path, plus the MCP tool (`POST /mcp · tool read_file`). */
export function FindingLocation({ finding, className }: { finding: Finding; className?: string }) {
  if (!finding.method && !finding.path) {
    return <span className={cn("font-mono text-[12.5px] text-fg/90", className)}>host-wide</span>;
  }
  return (
    <EndpointLabel
      method={finding.method}
      path={displayPath(finding.path) ?? "host-wide"}
      mcp={findingMcp(finding)}
      className={cn("flex-wrap gap-y-1", className)}
      pathClassName="text-fg/90"
    />
  );
}

/** `argument order_id` for MCP tool arguments, else `query:id`. */
export function ParameterLabel({
  finding,
  fallbackLocation,
}: {
  finding: Pick<Finding, "parameter" | "location">;
  /** Shown when the finding has no location (`param`). */
  fallbackLocation?: string;
}) {
  if (!finding.parameter) return null;
  const argument = mcpArgumentName(finding.parameter);
  if (argument) {
    return (
      <span className="font-mono" title={finding.parameter}>
        argument <span className="text-muted">{argument}</span>
      </span>
    );
  }
  const location = finding.location ?? fallbackLocation;
  return (
    <span className="font-mono">
      {location ? `${location}:` : ""}
      <span className="text-muted">{finding.parameter}</span>
    </span>
  );
}

export function FindingsTable({
  findings,
  sort,
  onSort,
  onOpen,
  selectedId,
  newIds,
}: {
  findings: readonly Finding[];
  sort: FindingSort;
  onSort: (sort: FindingSort) => void;
  onOpen: (finding: Finding) => void;
  selectedId: string | null;
  newIds?: ReadonlySet<string>;
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">Findings — select a row to see evidence, proof of concept and remediation</caption>
        <thead>
          <tr className="border-b border-line text-xs text-subtle">
            <SortHeader label="Severity" sortKey="severity" sort={sort} onSort={onSort} className="w-28 pl-5" />
            <SortHeader label="Finding" sortKey="title" sort={sort} onSort={onSort} />
            <SortHeader label="Endpoint" sortKey="endpoint" sort={sort} onSort={onSort} className="hidden md:table-cell" />
            <SortHeader label="Confidence" sortKey="confidence" sort={sort} onSort={onSort} className="hidden w-32 sm:table-cell" />
            <SortHeader label="Category" sortKey="category" sort={sort} onSort={onSort} className="hidden pr-5 xl:table-cell" />
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {findings.map((f) => {
            const selected = f.id === selectedId;
            const tool = findingMcpTool(f);
            return (
              <tr
                key={f.id}
                className={cn(
                  "group relative cursor-pointer transition-colors hover:bg-surface-2/70",
                  selected && "bg-brand/8 hover:bg-brand/10",
                  newIds?.has(f.id) && "motion-safe:animate-pop-in",
                )}
              >
                <td className="py-3 pr-3 pl-5 align-top">
                  <SeverityBadge severity={f.severity} />
                </td>
                <td className="max-w-[28rem] px-3 py-3 align-top">
                  <button
                    type="button"
                    onClick={() => {
                      onOpen(f);
                    }}
                    aria-haspopup="dialog"
                    className="block w-full text-left font-medium text-fg after:absolute after:inset-0 after:content-[''] focus-visible:outline-none group-focus-within:underline"
                  >
                    <span className="line-clamp-2">{f.title}</span>
                  </button>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-subtle">
                    <span className="font-mono">{f.rule_id}</span>
                    {f.parameter && !(tool !== null && f.parameter === tool && isMcpFinding(f)) ? (
                      <>
                        <span aria-hidden>·</span>
                        <ParameterLabel finding={f} />
                      </>
                    ) : null}
                    <span className="md:hidden">
                      · {f.method} {displayPath(f.path)}
                      {tool ? ` · tool ${tool}` : ""}
                    </span>
                  </div>
                </td>
                <td className="hidden max-w-[22rem] px-3 py-3 align-top md:table-cell">
                  <FindingLocation finding={f} />
                </td>
                <td className="hidden px-3 py-3 align-top sm:table-cell">
                  <ConfidenceBadge confidence={f.confidence} />
                </td>
                <td className="hidden py-3 pr-5 pl-3 align-top text-[13px] whitespace-nowrap text-muted xl:table-cell">
                  {categoryLabel(f.category)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
