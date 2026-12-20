import { ChevronLeft, ChevronRight, Plus, Radar } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";

import { useScans } from "../api/queries";
import { SCAN_STATUSES, type ScanStatus, type ScanSummary } from "../api/types";
import { PageHeader } from "../components/layout/PageHeader";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { DeleteScanDialog } from "../components/scans/DeleteScanDialog";
import { ScanTable } from "../components/scans/ScanTable";
import { Button, ButtonLink } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/EmptyState";
import { FilterChip } from "../components/ui/FilterChip";
import { SearchInput } from "../components/ui/SearchInput";
import { Skeleton } from "../components/ui/Spinner";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { formatNumber } from "../lib/format";
import { STATUS_META } from "../lib/severity";

const PAGE_SIZE = 25;

function isStatus(value: string | null): value is ScanStatus {
  return value !== null && (SCAN_STATUSES as readonly string[]).includes(value);
}

export function ScansPage() {
  const [params, setParams] = useSearchParams();
  const statusParam = params.get("status");
  const status: ScanStatus | "" = isStatus(statusParam) ? statusParam : "";
  const [q, setQ] = useState(params.get("q") ?? "");
  const debouncedQ = useDebouncedValue(q.trim(), 250);
  const page = Math.max(0, Number(params.get("page") ?? 0) || 0);
  const scans = useScans({ status, q: debouncedQ, limit: PAGE_SIZE, offset: page * PAGE_SIZE });
  const [toDelete, setToDelete] = useState<ScanSummary | null>(null);

  const update = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === "") next.delete(k);
      else next.set(k, v);
    }
    setParams(next, { replace: true });
  };

  const total = scans.data?.total ?? 0;
  const items = scans.data?.items ?? [];
  const from = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const to = Math.min(total, (page + 1) * PAGE_SIZE);
  const filtered = status !== "" || debouncedQ !== "";

  return (
    <>
      <PageHeader
        title="Scans"
        description="Every run of the kitten — from the dashboard, the CLI or CI — stored in the local data directory."
        actions={
          <ButtonLink to="/scans/new" variant="primary" icon={<Plus className="size-4" aria-hidden />}>
            New scan
          </ButtonLink>
        }
      />
      <Card>
        <div className="flex flex-col gap-3 border-b border-line p-4 lg:flex-row lg:items-center">
          <SearchInput
            value={q}
            onChange={(v) => {
              setQ(v);
              update({ q: v.trim() || null, page: null });
            }}
            label="Search scans"
            placeholder="Search name, target or scan id…"
            className="lg:w-80"
          />
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by status">
            <FilterChip
              pressed={status === ""}
              onClick={() => {
                update({ status: null, page: null });
              }}
            >
              All
            </FilterChip>
            {SCAN_STATUSES.filter((s) => s !== "pending").map((s) => (
              <FilterChip
                key={s}
                pressed={status === s}
                onClick={() => {
                  update({ status: status === s ? null : s, page: null });
                }}
              >
                {STATUS_META[s].label}
              </FilterChip>
            ))}
          </div>
          <div className="text-[13px] text-subtle lg:ml-auto" aria-live="polite">
            {scans.data ? `${formatNumber(total)} scan${total === 1 ? "" : "s"}` : null}
          </div>
        </div>
        {scans.isPending ? (
          <div className="space-y-3 p-5" aria-busy>
            {[0, 1, 2, 3, 4, 5].map((i) => (
              <Skeleton key={i} className="h-10" />
            ))}
          </div>
        ) : scans.isError ? (
          <QueryErrorState
            error={scans.error}
            onRetry={() => {
              void scans.refetch();
            }}
          />
        ) : items.length === 0 ? (
          filtered ? (
            <EmptyState
              compact
              icon={<Radar className="size-6" aria-hidden />}
              title="No scans match"
              description="Try a different search or status filter."
              actions={
                <Button
                  variant="outline"
                  onClick={() => {
                    setQ("");
                    update({ q: null, status: null, page: null });
                  }}
                >
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              icon={<span aria-hidden>🐾</span>}
              title="No vases knocked over yet"
              description={
                <>
                  Start a scan here, or run <code className="font-mono text-fg">chaos-kitten scan --demo</code> in a terminal — CLI runs
                  appear in this list too.
                </>
              }
              actions={
                <ButtonLink to="/scans/new" variant="primary" icon={<Plus className="size-4" aria-hidden />}>
                  New scan
                </ButtonLink>
              }
            />
          )
        ) : (
          <>
            <div className={scans.isPlaceholderData ? "opacity-60 transition-opacity" : undefined}>
              <ScanTable scans={items} onDelete={setToDelete} caption="Scans" />
            </div>
            {total > PAGE_SIZE ? (
              <nav aria-label="Pagination" className="flex items-center justify-between border-t border-line px-5 py-3 text-[13px] text-muted">
                <span>
                  {formatNumber(from)}–{formatNumber(to)} of {formatNumber(total)}
                </span>
                <div className="flex gap-1">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={page === 0}
                    onClick={() => {
                      update({ page: page - 1 > 0 ? String(page - 1) : null });
                    }}
                    icon={<ChevronLeft className="size-4" aria-hidden />}
                  >
                    Previous
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={to >= total}
                    onClick={() => {
                      update({ page: String(page + 1) });
                    }}
                  >
                    Next <ChevronRight className="size-4" aria-hidden />
                  </Button>
                </div>
              </nav>
            ) : null}
          </>
        )}
      </Card>
      <DeleteScanDialog
        scan={toDelete}
        onClose={() => {
          setToDelete(null);
        }}
      />
    </>
  );
}
