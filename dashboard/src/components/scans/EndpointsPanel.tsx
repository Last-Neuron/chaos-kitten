import { Lock, LockOpen, Route } from "lucide-react";
import { useMemo, useState } from "react";

import type { EndpointCoverage } from "../../api/types";
import { cn } from "../../lib/cn";
import { formatNumber } from "../../lib/format";
import { EmptyState } from "../ui/EmptyState";
import { MethodBadge } from "../ui/MethodBadge";
import { SearchInput } from "../ui/SearchInput";

export function EndpointsPanel({
  coverage,
  onShowFindings,
}: {
  coverage: readonly EndpointCoverage[];
  onShowFindings: (endpoint: EndpointCoverage) => void;
}) {
  const [q, setQ] = useState("");
  const rows = useMemo(() => {
    const terms = q.toLowerCase().split(/\s+/).filter(Boolean);
    return coverage.filter((c) => terms.every((t) => c.key.toLowerCase().includes(t)));
  }, [coverage, q]);
  const tested = coverage.filter((c) => !c.skipped_reason).length;
  const totals = coverage.reduce(
    (acc, c) => ({ requests: acc.requests + c.requests, cases: acc.cases + c.attack_cases, findings: acc.findings + c.findings }),
    { requests: 0, cases: 0, findings: 0 },
  );

  if (coverage.length === 0) {
    return (
      <EmptyState
        compact
        icon={<Route className="size-6" aria-hidden />}
        title="No endpoints yet"
        description="Endpoints appear once the spec has been parsed. Failed scans may never get this far."
      />
    );
  }

  return (
    <>
      <div className="flex flex-col gap-3 border-b border-line p-4 sm:flex-row sm:items-center">
        <SearchInput value={q} onChange={setQ} label="Filter endpoints" placeholder="Filter by method or path…" className="sm:w-80" />
        <p className="text-[13px] text-subtle sm:ml-auto">
          {tested} of {coverage.length} endpoints tested · {formatNumber(totals.requests)} requests
        </p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-sm">
          <caption className="sr-only">Endpoint coverage</caption>
          <thead>
            <tr className="border-b border-line text-xs text-subtle">
              <th scope="col" className="py-2.5 pr-3 pl-5 font-medium">
                Endpoint
              </th>
              <th scope="col" className="hidden px-3 py-2.5 font-medium sm:table-cell">
                Auth
              </th>
              <th scope="col" className="px-3 py-2.5 text-right font-medium">
                Requests
              </th>
              <th scope="col" className="hidden px-3 py-2.5 text-right font-medium md:table-cell">
                Attack cases
              </th>
              <th scope="col" className="px-3 py-2.5 text-right font-medium">
                Findings
              </th>
              <th scope="col" className="hidden py-2.5 pr-5 pl-3 font-medium lg:table-cell">
                Coverage
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rows.map((c) => (
              <tr key={c.key} className={cn("hover:bg-surface-2/60", c.skipped_reason && "text-subtle")}>
                <td className="py-2.5 pr-3 pl-5">
                  <div className="flex min-w-0 items-center gap-2">
                    <MethodBadge method={c.method} />
                    <span className="truncate font-mono text-[12.5px]">{c.path}</span>
                  </div>
                </td>
                <td className="hidden px-3 py-2.5 sm:table-cell">
                  {c.requires_auth ? (
                    <span className="inline-flex items-center gap-1 text-xs text-muted">
                      <Lock className="size-3.5" aria-hidden /> Required
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs text-subtle">
                      <LockOpen className="size-3.5" aria-hidden /> Public
                    </span>
                  )}
                </td>
                <td className="px-3 py-2.5 text-right text-muted tabular-nums">{formatNumber(c.requests)}</td>
                <td className="hidden px-3 py-2.5 text-right text-muted tabular-nums md:table-cell">{formatNumber(c.attack_cases)}</td>
                <td className="px-3 py-2.5 text-right tabular-nums">
                  {c.findings > 0 ? (
                    <button
                      type="button"
                      onClick={() => {
                        onShowFindings(c);
                      }}
                      className="rounded-md px-1.5 py-0.5 font-semibold text-brand-strong hover:bg-brand/10"
                      aria-label={`Show ${c.findings} findings for ${c.key}`}
                    >
                      {c.findings}
                    </button>
                  ) : (
                    <span className="text-subtle">0</span>
                  )}
                </td>
                <td className="hidden py-2.5 pr-5 pl-3 text-xs lg:table-cell">
                  {c.skipped_reason ? (
                    <span className="text-warn" title={c.skipped_reason}>
                      Skipped — {c.skipped_reason}
                    </span>
                  ) : c.requests > 0 ? (
                    <span className="text-ok">Tested</span>
                  ) : (
                    <span className="text-subtle">Waiting</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="border-t border-line text-[13px] font-medium">
              <td className="py-2.5 pr-3 pl-5 text-muted">Total</td>
              <td className="hidden sm:table-cell" />
              <td className="px-3 py-2.5 text-right tabular-nums">{formatNumber(totals.requests)}</td>
              <td className="hidden px-3 py-2.5 text-right tabular-nums md:table-cell">{formatNumber(totals.cases)}</td>
              <td className="px-3 py-2.5 text-right tabular-nums">{formatNumber(totals.findings)}</td>
              <td className="hidden lg:table-cell" />
            </tr>
          </tfoot>
        </table>
      </div>
    </>
  );
}
