import { FileDown, ListTree, ScrollText, ShieldAlert } from "lucide-react";
import { useCallback, useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router";

import { errorMessage } from "../api/errors";
import { useCancelScan, useScan } from "../api/queries";
import { isTerminalStatus, type EndpointCoverage, type Finding } from "../api/types";
import { FindingDrawer } from "../components/findings/FindingDrawer";
import { FindingFilters } from "../components/findings/FindingFilters";
import { FindingsTable } from "../components/findings/FindingsTable";
import { KittenScene } from "../components/layout/Logo";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { ActivityPanel } from "../components/scans/ActivityPanel";
import { DeleteScanDialog } from "../components/scans/DeleteScanDialog";
import { EndpointsPanel } from "../components/scans/EndpointsPanel";
import { ReportsPanel } from "../components/scans/ReportsPanel";
import { ScanHeader } from "../components/scans/ScanHeader";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Dialog } from "../components/ui/Dialog";
import { EmptyState } from "../components/ui/EmptyState";
import { SeverityBar } from "../components/ui/SeverityBar";
import { SeverityStrip } from "../components/ui/SeverityStrip";
import { Skeleton } from "../components/ui/Spinner";
import { Tabs } from "../components/ui/Tabs";
import { useToast } from "../components/ui/toastContext";
import { useDocumentTitle } from "../hooks/useDocumentTitle";
import { useScanLive } from "../hooks/useScanLive";
import {
  DEFAULT_FINDING_SORT,
  EMPTY_FINDING_FILTER,
  facetCounts,
  filterFindings,
  isFilterActive,
  sortFindings,
  toggle,
  type FindingFilter,
  type FindingSort,
} from "../lib/filters";
import { formatNumber } from "../lib/format";
import { coverageMcp } from "../lib/mcp";
import { mergeFindings } from "../lib/progress";
import { scanTitle } from "../lib/scans";

const TABS = ["findings", "endpoints", "activity", "reports"] as const;
type TabKey = (typeof TABS)[number];

function isTab(value: string | null): value is TabKey {
  return value !== null && (TABS as readonly string[]).includes(value);
}

function DetailSkeleton() {
  return (
    <div className="space-y-5" aria-busy>
      <Skeleton className="w-40" />
      <Skeleton className="h-8 w-80 max-w-full" />
      <Skeleton className="w-[28rem] max-w-full" />
      <Skeleton className="h-64 rounded-[22px]" />
      <Skeleton className="h-96 rounded-2xl" />
    </div>
  );
}

export function ScanDetailPage() {
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const scan = useScan(scanId);
  const live = useScanLive(scanId, scan.isSuccess);
  const [params, setParams] = useSearchParams();
  const tabParam = params.get("tab");
  const tab: TabKey = isTab(tabParam) ? tabParam : "findings";
  const findingId = params.get("finding");
  const [filter, setFilter] = useState<FindingFilter>(EMPTY_FINDING_FILTER);
  const [sort, setSort] = useState<FindingSort>(DEFAULT_FINDING_SORT);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const cancel = useCancelScan();
  const { toast } = useToast();

  const data = scan.data;
  useDocumentTitle(data ? scanTitle(data) : "Scan");
  const running = data ? !isTerminalStatus(data.status) && live.finished === null : false;

  const findings = useMemo<Finding[]>(() => {
    if (!data) return [];
    return isTerminalStatus(data.status) ? data.findings : mergeFindings(data.findings, live.findings);
  }, [data, live.findings]);
  const storedIds = useMemo(() => new Set(data?.findings.map((f) => f.id) ?? []), [data]);
  const newIds = useMemo(() => new Set(live.findings.filter((f) => !storedIds.has(f.id)).map((f) => f.id)), [live.findings, storedIds]);
  const visible = useMemo(() => sortFindings(filterFindings(findings, filter), sort), [findings, filter, sort]);
  const counts = facetCounts(findings).severity;

  const setParam = useCallback(
    (patch: Record<string, string | null>, push = false) => {
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          for (const [k, v] of Object.entries(patch)) {
            if (v === null) next.delete(k);
            else next.set(k, v);
          }
          return next;
        },
        { replace: !push },
      );
    },
    [setParams],
  );

  const openFinding = useCallback(
    (id: string) => {
      setParam({ finding: id, tab: null }, findingId === null);
    },
    [setParam, findingId],
  );
  const closeFinding = useCallback(() => {
    setParam({ finding: null });
  }, [setParam]);

  const selected = findingId ? (findings.find((f) => f.id === findingId) ?? null) : null;
  const order = selected && visible.some((f) => f.id === selected.id) ? visible : sortFindings(findings, sort);
  const index = selected ? order.findIndex((f) => f.id === selected.id) : -1;
  const prev = index > 0 ? order[index - 1] : undefined;
  const next = index >= 0 && index < order.length - 1 ? order[index + 1] : undefined;

  const showEndpointFindings = (endpoint: EndpointCoverage) => {
    // An MCP tool's findings carry its key in their path (`/mcp#tool.read_file`).
    const mcp = coverageMcp(endpoint);
    setFilter({ ...EMPTY_FINDING_FILTER, q: mcp?.kind === "tool" && mcp.tool ? `${endpoint.path}#tool.${mcp.tool}` : endpoint.path });
    setParam({ tab: null });
  };

  if (scan.isPending) return <DetailSkeleton />;
  if (scan.isError || !data) {
    return (
      <Card>
        <QueryErrorState
          error={scan.error}
          notFoundTitle="Scan not found"
          onRetry={() => {
            void scan.refetch();
          }}
        />
      </Card>
    );
  }

  const findingsBody = (() => {
    if (findings.length === 0) {
      if (running) {
        return (
          <EmptyState
            art={<KittenScene scene="waiting" />}
            title="Nothing knocked over yet"
            description="The kitten is still prowling. Findings appear here the moment they are confirmed."
          />
        );
      }
      if (data.status === "failed") {
        return (
          <EmptyState
            icon={<ShieldAlert className="size-6" aria-hidden />}
            title="No findings: the scan didn’t get that far"
            description="See the error above and the Activity tab for what went wrong."
          />
        );
      }
      return (
        <EmptyState
          art={<KittenScene scene="waiting" />}
          title="No vases knocked over"
          description={`No findings for ${data.coverage.length || data.stats.endpoints} endpoints at this intensity. Try a higher intensity or more profiles to dig deeper.`}
        />
      );
    }
    return (
      <>
        <FindingFilters findings={findings} filter={filter} onChange={setFilter} resultCount={visible.length} showSeverity={false} />
        {visible.length === 0 ? (
          <EmptyState
            compact
            title="No findings match these filters"
            description="Loosen a filter or clear the search."
            actions={
              <Button
                variant="outline"
                onClick={() => {
                  setFilter(EMPTY_FINDING_FILTER);
                }}
              >
                Clear filters
              </Button>
            }
          />
        ) : (
          <FindingsTable
            findings={visible}
            sort={sort}
            onSort={setSort}
            onOpen={(f) => {
              openFinding(f.id);
            }}
            selectedId={findingId}
            newIds={newIds}
          />
        )}
      </>
    );
  })();

  return (
    <div className="space-y-6">
      <ScanHeader
        scan={data}
        live={live}
        connection={live.connection}
        onCancel={() => {
          setConfirmCancel(true);
        }}
        onDelete={() => {
          setConfirmDelete(true);
        }}
      >
        <div className="mb-3 flex flex-wrap items-baseline gap-x-2">
          <span className="text-display-3-semibold tracking-tight tabular-nums">{formatNumber(findings.length)}</span>
          <span className="text-headline-regular text-muted">
            finding{findings.length === 1 ? "" : "s"}
            {running ? " so far" : ""}
          </span>
        </div>
        <SeverityBar counts={counts} height="h-2.5" className="mb-3" emptyLabel={running ? "No findings yet" : "No findings"} />
        <SeverityStrip
          counts={counts}
          selected={filter.severities}
          onToggle={(s) => {
            setFilter({ ...filter, severities: toggle(filter.severities, s) });
            setParam({ tab: null });
          }}
        />
      </ScanHeader>

      <Card className="overflow-hidden">
        <Tabs
          label="Scan sections"
          value={tab}
          onChange={(t) => {
            setParam({ tab: t === "findings" ? null : t });
          }}
          items={[
            { id: "findings", label: "Findings", icon: ShieldAlert, count: findings.length },
            { id: "endpoints", label: "Endpoints", icon: ListTree, count: data.coverage.length },
            { id: "activity", label: "Activity", icon: ScrollText, count: live.events.length || null },
            { id: "reports", label: "Reports", icon: FileDown },
          ]}
        >
          {tab === "findings" ? findingsBody : null}
          {tab === "endpoints" ? <EndpointsPanel coverage={data.coverage} onShowFindings={showEndpointFindings} /> : null}
          {tab === "activity" ? (
            <ActivityPanel events={live.events} connection={live.connection} live={running} onOpenFinding={openFinding} />
          ) : null}
          {tab === "reports" ? <ReportsPanel scanId={data.id} running={running} /> : null}
        </Tabs>
        {isFilterActive(filter) && tab !== "findings" ? (
          <p className="border-t border-line px-5 py-2 text-caption-1-regular text-subtle">Findings filters are active.</p>
        ) : null}
      </Card>

      <FindingDrawer
        scanId={data.id}
        finding={selected}
        position={selected && index >= 0 ? { index, total: order.length } : null}
        onClose={closeFinding}
        onPrev={
          prev
            ? () => {
                setParam({ finding: prev.id });
              }
            : null
        }
        onNext={
          next
            ? () => {
                setParam({ finding: next.id });
              }
            : null
        }
      />

      <Dialog
        open={confirmCancel}
        onClose={() => {
          setConfirmCancel(false);
        }}
        role="alertdialog"
        size="sm"
        title="Cancel this scan?"
        description="The kitten stops after the requests already in flight. Findings so far are kept and the scan is marked cancelled."
        footer={
          <>
            <Button
              variant="ghost"
              autoFocus
              onClick={() => {
                setConfirmCancel(false);
              }}
            >
              Keep scanning
            </Button>
            <Button
              variant="danger"
              loading={cancel.isPending}
              onClick={() => {
                cancel.mutate(data.id, {
                  onSuccess: () => {
                    setConfirmCancel(false);
                    toast({ tone: "info", title: "Scan cancelled", description: "Findings collected so far are kept." });
                  },
                  onError: (error) => {
                    setConfirmCancel(false);
                    toast({ tone: "error", title: "Could not cancel the scan", description: errorMessage(error) });
                  },
                });
              }}
            >
              Cancel scan
            </Button>
          </>
        }
      />
      <DeleteScanDialog
        scan={confirmDelete ? data : null}
        onClose={() => {
          setConfirmDelete(false);
        }}
        onDeleted={() => {
          void navigate("/scans");
        }}
      />
    </div>
  );
}
