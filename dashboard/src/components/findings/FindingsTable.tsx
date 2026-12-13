import { ArrowDown, ArrowUp, ChevronsUpDown } from "lucide-react";
import type { ReactNode } from "react";

import type { Finding } from "../../api/types";
import { cn } from "../../lib/cn";
import type { FindingSort, FindingSortKey } from "../../lib/filters";
import { categoryLabel } from "../../lib/severity";
import { ConfidenceBadge } from "../ui/ConfidenceBadge";
import { MethodBadge } from "../ui/MethodBadge";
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

export function FindingLocation({ finding, className }: { finding: Pick<Finding, "method" | "path" | "parameter" | "location">; className?: string }) {
  return (
    <div className={cn("flex min-w-0 items-center gap-2", className)}>
      {finding.method ? <MethodBadge method={finding.method} /> : null}
      <span className="min-w-0 truncate font-mono text-[12.5px] text-fg/90">{finding.path ?? "host-wide"}</span>
    </div>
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
                    {f.parameter ? (
                      <span className="font-mono">
                        · {f.location ? `${f.location}:` : ""}
                        <span className="text-muted">{f.parameter}</span>
                      </span>
                    ) : null}
                    <span className="md:hidden">
                      · {f.method} {f.path}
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
