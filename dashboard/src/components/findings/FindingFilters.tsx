import { FilterX } from "lucide-react";

import { CONFIDENCES, SEVERITIES, type Finding } from "../../api/types";
import { facetCounts, isFilterActive, toggle, type FindingFilter } from "../../lib/filters";
import { categoryLabel, CONFIDENCE_META, SEVERITY_META } from "../../lib/severity";
import { cn } from "../../lib/cn";
import { FilterChip } from "../ui/FilterChip";
import { SearchInput } from "../ui/SearchInput";

export function FindingFilters({
  findings,
  filter,
  onChange,
  resultCount,
  showSeverity = true,
}: {
  findings: readonly Finding[];
  filter: FindingFilter;
  onChange: (filter: FindingFilter) => void;
  resultCount: number;
  /** Off where the page already filters by severity above the table. */
  showSeverity?: boolean;
}) {
  const counts = facetCounts(findings);
  const categories = Object.keys(counts.category).sort((a, b) => categoryLabel(a).localeCompare(categoryLabel(b)));
  const active = isFilterActive(filter);
  return (
    <div className="space-y-3 border-b border-line p-4">
      <div className="flex flex-col gap-3 md:flex-row md:items-center">
        <SearchInput
          value={filter.q}
          onChange={(q) => {
            onChange({ ...filter, q });
          }}
          label="Search findings"
          placeholder="Search title, endpoint, parameter, CWE…"
          className="md:w-96"
        />
        {categories.length > 1 ? (
          <select
            aria-label="Category"
            className="field-input h-9 py-0 md:w-60"
            value={filter.categories[0] ?? ""}
            onChange={(e) => {
              onChange({ ...filter, categories: e.target.value ? [e.target.value] : [] });
            }}
          >
            <option value="">All categories ({findings.length})</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {categoryLabel(c)} ({counts.category[c] ?? 0})
              </option>
            ))}
          </select>
        ) : null}
        <div className="flex items-center gap-3 text-body-2-regular text-subtle md:ml-auto">
          <span aria-live="polite">
            {active ? `${String(resultCount)} of ${String(findings.length)}` : findings.length} finding{findings.length === 1 ? "" : "s"}
          </span>
          {active ? (
            <button
              type="button"
              onClick={() => {
                onChange({ severities: [], confidences: [], categories: [], q: "" });
              }}
              className="inline-flex items-center gap-1 rounded-md px-1.5 py-1 font-medium text-fg hover:bg-surface-2"
            >
              <FilterX className="size-3.5" aria-hidden />
              Clear filters
            </button>
          ) : null}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        {showSeverity ? (
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity">
            <span className="mr-0.5 text-caption-1-regular font-medium text-subtle">Severity</span>
            {SEVERITIES.map((s) => (
              <FilterChip
                key={s}
                pressed={filter.severities.includes(s)}
                count={counts.severity[s]}
                className={cn(counts.severity[s] === 0 && !filter.severities.includes(s) && "opacity-50")}
                onClick={() => {
                  onChange({ ...filter, severities: toggle(filter.severities, s) });
                }}
              >
                <span aria-hidden className={cn("size-2 rounded-full", SEVERITY_META[s].dot)} />
                {SEVERITY_META[s].label}
              </FilterChip>
            ))}
          </div>
        ) : null}
        <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Confidence">
          <span className="mr-0.5 text-caption-1-regular font-medium text-subtle">Confidence</span>
          {CONFIDENCES.map((c) => (
            <FilterChip
              key={c}
              pressed={filter.confidences.includes(c)}
              count={counts.confidence[c]}
              className={cn(counts.confidence[c] === 0 && !filter.confidences.includes(c) && "opacity-50")}
              onClick={() => {
                onChange({ ...filter, confidences: toggle(filter.confidences, c) });
              }}
            >
              {CONFIDENCE_META[c].label}
            </FilterChip>
          ))}
        </div>
      </div>
    </div>
  );
}
