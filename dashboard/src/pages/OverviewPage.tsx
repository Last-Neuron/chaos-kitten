import { ArrowRight, Crosshair, FileSearch, Plus, Radar, Send, ShieldAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";

import { useScans } from "../api/queries";
import type { ScanSummary, Severity } from "../api/types";
import { KittenScene } from "../components/layout/Logo";
import { PageHeader } from "../components/layout/PageHeader";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { DeleteScanDialog } from "../components/scans/DeleteScanDialog";
import { LiveScanCard } from "../components/scans/LiveScanCard";
import { ScanTable } from "../components/scans/ScanTable";
import { ButtonLink } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { CodeBlock } from "../components/ui/CodeBlock";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { SeverityBar } from "../components/ui/SeverityBar";
import { Skeleton } from "../components/ui/Spinner";
import { buttonClasses } from "../components/ui/styles";
import { StatTile } from "../components/ui/StatTile";
import { isTerminalStatus } from "../api/types";
import { useNow } from "../hooks/useNow";
import { DOCS_URL } from "../lib/env";
import { formatNumber, formatRelative, hostOf, pluralize } from "../lib/format";
import { latestPerTarget, sumBySeverity } from "../lib/scans";
import { SEVERITY_META, SEVERITY_ORDER, totalFindings } from "../lib/severity";

const QUICKSTART = `pip install chaos-kitten
chaos-kitten demo          # start the vulnerable demo lab on :5000
chaos-kitten scan --demo   # scan it, write HTML + JSON reports`;

function SeverityBreakdown({ scans }: { scans: readonly ScanSummary[] }) {
  const [mode, setMode] = useState<"latest" | "all">("latest");
  const latest = useMemo(() => latestPerTarget(scans), [scans]);
  const counts = sumBySeverity(mode === "latest" ? latest : scans.filter((s) => s.status !== "failed"));
  const total = totalFindings(counts);
  const max = Math.max(1, ...SEVERITY_ORDER.map((s) => counts[s]));
  return (
    <Card aria-labelledby="sev-breakdown">
      <CardHeader
        id="sev-breakdown"
        title="Findings by severity"
        description={
          mode === "latest"
            ? `Latest scan of each target · ${pluralize(latest.length, "target")}`
            : `Every scan, including repeats · ${pluralize(scans.length, "scan")}`
        }
      />
      <CardBody>
        <SegmentedControl
          size="sm"
          label="Which scans to count"
          value={mode}
          onChange={setMode}
          options={[
            { value: "latest", label: "Latest per target" },
            { value: "all", label: "All scans" },
          ]}
        />
        <div className="mt-4 flex items-baseline gap-2">
          <span className="text-display-3-semibold tracking-tight tabular-nums">{formatNumber(total)}</span>
          <span className="text-body-regular text-muted">findings</span>
        </div>
        <SeverityBar counts={counts} className="mt-3" height="h-2.5" />
        <ul className="mt-5 space-y-2.5">
          {SEVERITY_ORDER.map((s) => (
            <li key={s} className="grid grid-cols-[5.5rem_1fr_2.5rem] items-center gap-3 text-body-regular">
              <SeverityBadge severity={s} />
              <span className="h-1.5 overflow-hidden rounded-full bg-surface-3" aria-hidden>
                <span
                  className="block h-full rounded-full transition-[width] duration-500"
                  style={{ width: `${(counts[s] / max) * 100}%`, background: SEVERITY_META[s].color }}
                />
              </span>
              <span className="text-right font-medium tabular-nums">{formatNumber(counts[s])}</span>
            </li>
          ))}
        </ul>
      </CardBody>
    </Card>
  );
}

function TargetsCard({ scans }: { scans: readonly ScanSummary[] }) {
  const latest = latestPerTarget(scans).slice(0, 6);
  return (
    <Card aria-labelledby="targets-title" className="overflow-hidden">
      <CardHeader id="targets-title" title="Targets" description="Where each API stands after its latest scan" />
      <ul className="divide-y divide-line border-t border-line">
        {latest.map((scan) => {
          const sev: Severity | null = SEVERITY_ORDER.find((s) => scan.stats.by_severity[s] > 0) ?? null;
          return (
            <li key={scan.target} className="relative flex items-center gap-4 px-5 py-3 hover:bg-surface-2">
              <div className="min-w-0 flex-1">
                <Link
                  to={`/scans/${encodeURIComponent(scan.id)}`}
                  className="block truncate text-body-regular font-medium after:absolute after:inset-0 after:content-['']"
                >
                  {scan.api_title ?? hostOf(scan.target)}
                </Link>
                <p className="truncate font-mono text-caption-1-regular text-subtle">
                  {hostOf(scan.target)} <span className="font-sans">· {formatRelative(scan.finished_at ?? scan.started_at)}</span>
                </p>
              </div>
              <div className="hidden w-32 shrink-0 sm:block">
                <SeverityBar counts={scan.stats.by_severity} height="h-1.5" emptyLabel="No findings" />
              </div>
              <div className="w-20 text-right">
                {sev ? <SeverityBadge severity={sev} /> : <span className="text-caption-1-regular font-medium text-ok">Clean</span>}
              </div>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

function FirstScanHero() {
  return (
    <section aria-labelledby="first-scan" className="card p-6 sm:p-10">
      <div className="grid grid-cols-[minmax(0,1fr)] gap-8 lg:grid-cols-2 lg:items-end">
        <div>
          <KittenScene scene="waiting" className="mb-6" />
          <h2 id="first-scan" className="text-display-4-semibold tracking-tight text-balance">
            No vases knocked over yet
          </h2>
          <p className="mt-2 max-w-xl text-headline-regular text-muted">
            Point Chaos Kitten at an API and it tries every endpoint: SQL injection, XSS, broken access control, missing auth, leaked
            secrets and more. Each attack is compared with a normal request first, which keeps false alarms low.
          </p>
          <div className="mt-6 flex flex-wrap gap-2">
            <ButtonLink to="/scans/new" variant="primary" size="lg" icon={<Plus className="size-4" aria-hidden />}>
              Start your first scan
            </ButtonLink>
            <a href={DOCS_URL} target="_blank" rel="noreferrer" className={buttonClasses("outline", "lg")}>
              Read the docs <ArrowRight className="size-4" aria-hidden />
            </a>
          </div>
        </div>
        <div>
          <p className="mb-2 text-body-regular text-muted">
            Or try it on the bundled demo lab, which is vulnerable on purpose. Terminal scans that use the same data directory show up here
            too.
          </p>
          <CodeBlock code={QUICKSTART} label="Terminal" copyLabel="Copy" />
        </div>
      </div>
    </section>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-6" aria-busy>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        {[0, 1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-32 rounded-2xl" />
        ))}
      </div>
      <div className="card space-y-4 p-5">
        {[0, 1, 2, 3, 4].map((i) => (
          <Skeleton key={i} className="h-9" />
        ))}
      </div>
    </div>
  );
}

export function OverviewPage() {
  const scans = useScans({ limit: 200 });
  const [toDelete, setToDelete] = useState<ScanSummary | null>(null);
  const items = useMemo(() => scans.data?.items ?? [], [scans.data]);
  const running = items.filter((s) => !isTerminalStatus(s.status));
  const latest = useMemo(() => latestPerTarget(items), [items]);
  const openCounts = sumBySeverity(latest);
  const targets = new Set(items.map((s) => s.target)).size;
  const requests = items.reduce((sum, s) => sum + s.stats.requests_sent, 0);
  const now = useNow(true, 60_000);
  const weekAgo = now - 7 * 24 * 3600 * 1000;
  const thisWeek = items.filter((s) => Date.parse(s.started_at) >= weekAgo).length;
  const lastScan = items[0];

  return (
    <>
      <PageHeader
        title="Overview"
        description="Where every API you scan stands right now."
        actions={
          items.length > 0 ? (
            <ButtonLink to="/profiles" variant="outline">
              Browse profiles
            </ButtonLink>
          ) : null
        }
      />
      {scans.isPending ? (
        <OverviewSkeleton />
      ) : scans.isError ? (
        <Card>
          <QueryErrorState
            error={scans.error}
            onRetry={() => {
              void scans.refetch();
            }}
          />
        </Card>
      ) : items.length === 0 ? (
        <FirstScanHero />
      ) : (
        <div className="space-y-6">
          {running.slice(0, 2).map((scan) => (
            <LiveScanCard key={scan.id} scan={scan} />
          ))}

          <section aria-label="Key numbers" className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <StatTile
              tone="coral"
              label="Open critical & high"
              value={formatNumber(openCounts.critical + openCounts.high)}
              sublabel={`${openCounts.critical} critical · ${openCounts.high} high (latest scans)`}
              icon={<ShieldAlert className="size-4" aria-hidden />}
            />
            <StatTile
              tone="lemon"
              label="Open findings"
              value={formatNumber(totalFindings(openCounts))}
              sublabel={`across ${pluralize(latest.length, "target")}`}
              icon={<FileSearch className="size-4" aria-hidden />}
            />
            <StatTile
              tone="sky"
              label="Scans"
              value={formatNumber(scans.data.total)}
              sublabel={`${thisWeek} this week · ${pluralize(targets, "target")}`}
              icon={<Radar className="size-4" aria-hidden />}
            />
            <StatTile
              tone="mint"
              label="Requests sent"
              value={formatNumber(requests)}
              sublabel={lastScan ? `last scan ${formatRelative(lastScan.started_at)}` : undefined}
              icon={<Send className="size-4" aria-hidden />}
            />
          </section>

          <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-3">
            <div className="space-y-6 xl:col-span-2">
              <Card aria-labelledby="recent-title" className="overflow-hidden">
                <CardHeader
                  id="recent-title"
                  title="Recent scans"
                  description="Live and finished runs, newest first"
                  actions={
                    <Link to="/scans" className="link inline-flex items-center gap-1 text-body-regular">
                      View all <ArrowRight className="size-4" aria-hidden />
                    </Link>
                  }
                />
                <ScanTable scans={items.slice(0, 6)} compact caption="Recent scans" onDelete={setToDelete} />
              </Card>
              <TargetsCard scans={items} />
            </div>
            <div className="space-y-6">
              <SeverityBreakdown scans={items} />
              <Card aria-labelledby="qs-title">
                <CardHeader
                  id="qs-title"
                  icon={<Crosshair className="size-4" aria-hidden />}
                  title="Scan from your terminal"
                  description="Same engine and data directory, so those runs show up here."
                />
                <CardBody>
                  <CodeBlock
                    code={`chaos-kitten scan --demo\n\nchaos-kitten scan \\\n  -t http://127.0.0.1:5000 \\\n  -s openapi.yaml \\\n  -f html -f sarif`}
                    label="Terminal"
                  />
                </CardBody>
              </Card>
            </div>
          </div>
        </div>
      )}
      <DeleteScanDialog
        scan={toDelete}
        onClose={() => {
          setToDelete(null);
        }}
      />
    </>
  );
}
