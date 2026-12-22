import { useQuery } from "@tanstack/react-query";
import { BookOpen, ChevronLeft, ChevronRight, ExternalLink, Microscope, ShieldCheck, SquareTerminal, Wrench } from "lucide-react";
import { useEffect, type ReactNode } from "react";

import { Kbd } from "@/components/base/kbd/kbd";

import { useApi } from "../../api/apiContext";
import type { Finding } from "../../api/types";
import { curlFromExchange } from "../../lib/curl";
import { formatDateTime } from "../../lib/format";
import { findingMcp, highlightTerms, isMcpFinding } from "../../lib/mcp";
import { categoryLabel } from "../../lib/severity";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { CodeBlock } from "../ui/CodeBlock";
import { ConfidenceBadge } from "../ui/ConfidenceBadge";
import { CopyButton } from "../ui/CopyButton";
import { Drawer } from "../ui/Drawer";
import { RichText } from "../ui/RichText";
import { SeverityBadge } from "../ui/SeverityBadge";
import { Skeleton } from "../ui/Spinner";
import { TaxonomyChip } from "../ui/TaxonomyChip";
import { ExchangeViewer } from "./ExchangeViewer";
import { FindingLocation, ParameterLabel } from "./FindingsTable";

function Section({ title, icon, children, aside }: { title: string; icon: ReactNode; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="space-y-3">
      <div className="flex items-center gap-2">
        <span className="text-subtle">{icon}</span>
        <h3 className="text-headline-semibold">{title}</h3>
        {aside ? <div className="ml-auto">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}

/** Full detail of one finding. Live findings (streamed without exchanges) are re-fetched in full. */
export function FindingDrawer({
  scanId,
  finding,
  position,
  onClose,
  onPrev,
  onNext,
}: {
  scanId: string;
  finding: Finding | null;
  position: { index: number; total: number } | null;
  onClose: () => void;
  onPrev: (() => void) | null;
  onNext: (() => void) | null;
}) {
  const api = useApi();
  // Live findings (from the event stream) carry no exchanges: load the stored one.
  const needsDetail = finding !== null && finding.evidence.exchanges.length === 0;
  const detail = useQuery({
    queryKey: ["finding", scanId, finding?.id ?? ""],
    queryFn: ({ signal }) => api.getFinding(scanId, finding?.id ?? "", signal),
    enabled: needsDetail,
  });
  const full = needsDetail && detail.data ? detail.data : finding;

  // "[" / "]" step through findings while the drawer is open.
  useEffect(() => {
    if (!finding) return;
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName)) return;
      if (e.key === "[" && onPrev) onPrev();
      if (e.key === "]" && onNext) onNext();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
    };
  }, [finding, onPrev, onNext]);

  if (!full) return null;

  const highlight = highlightTerms(full);
  const exchanges = full.evidence.exchanges;
  const mcp = isMcpFinding(full);
  const tool = findingMcp(full)?.tool ?? null;
  const poc = full.poc ?? (exchanges[0] ? curlFromExchange(exchanges[0]) : null);

  return (
    <Drawer
      open
      onClose={onClose}
      width="lg"
      title={full.title}
      subtitle={
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <FindingLocation finding={full} className="min-w-0" />
          {full.parameter && full.parameter !== tool ? (
            <span className="text-caption-1-regular text-subtle">
              <ParameterLabel finding={full} fallbackLocation="param" />
            </span>
          ) : null}
        </div>
      }
      header={
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <SeverityBadge severity={full.severity} size="md" />
          <span className="rounded-md bg-surface-2 px-1.5 py-1">
            <ConfidenceBadge confidence={full.confidence} />
          </span>
          <Badge size="md">{categoryLabel(full.category)}</Badge>
          {full.cwe.map((c) => (
            <TaxonomyChip key={c} value={c} kind="cwe" />
          ))}
          {full.owasp.map((o) => (
            <TaxonomyChip key={o} value={o} kind="owasp" />
          ))}
        </div>
      }
      footer={
        <div className="flex items-center justify-between gap-2">
          <Button size="sm" variant="ghost" disabled={!onPrev} onClick={onPrev ?? undefined} icon={<ChevronLeft className="size-4" aria-hidden />}>
            Previous
          </Button>
          {position ? (
            <span className="text-caption-1-regular text-subtle tabular-nums">
              {position.index + 1} of {position.total}
              <span className="hidden sm:inline">
                {" "}
                · <Kbd>[</Kbd> <Kbd>]</Kbd> to step
              </span>
            </span>
          ) : null}
          <Button size="sm" variant="ghost" disabled={!onNext} onClick={onNext ?? undefined}>
            Next <ChevronRight className="size-4" aria-hidden />
          </Button>
        </div>
      }
    >
      <div className="space-y-7">
        {full.accepted ? (
          <Section title={full.accepted.until ? `Accepted until ${full.accepted.until}` : "Accepted"} icon={<ShieldCheck className="size-4" aria-hidden />}>
            <p className="text-body-regular">{full.accepted.reason}</p>
          </Section>
        ) : null}

        {full.description ? (
          <Section title="What the kitten found" icon={<Microscope className="size-4" aria-hidden />}>
            <RichText text={full.description} />
          </Section>
        ) : null}

        <Section title="Evidence" icon={<ShieldCheck className="size-4" aria-hidden />}>
          <div className="rounded-2xl bg-surface-2 px-4 py-3.5">
            <RichText text={full.evidence.summary} />
            {full.evidence.matched.length > 0 ? (
              <div className="mt-3">
                <p className="mb-1.5 text-caption-1-regular font-medium text-subtle">Matched</p>
                <ul className="flex flex-wrap gap-1.5">
                  {full.evidence.matched.map((m) => (
                    <li key={m}>
                      <mark className="rounded-md bg-sev-medium-bg px-1.5 py-0.5 font-mono text-caption-1-regular break-all text-sev-medium-fg">
                        {m}
                      </mark>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {full.payload ? (
              <div className="mt-3">
                <p className="mb-1.5 text-caption-1-regular font-medium text-subtle">Payload</p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 rounded-md bg-code px-2 py-1 font-mono text-caption-1-regular break-all">{full.payload}</code>
                  <CopyButton text={full.payload} label="Copy payload" />
                </div>
              </div>
            ) : null}
          </div>
          {needsDetail && detail.isPending ? (
            <div className="space-y-2" aria-busy>
              <Skeleton className="h-6 w-40" />
              <Skeleton className="h-40" />
            </div>
          ) : null}
          {exchanges.map((ex, i) => (
            <ExchangeViewer
              key={ex.id}
              exchange={ex}
              title={exchanges.length > 1 ? `Attack exchange ${i + 1} of ${exchanges.length}` : "Attack exchange"}
              highlight={highlight}
              baseline={i === 0 ? (full.evidence.baseline ?? null) : null}
              tool={tool}
            />
          ))}
        </Section>

        {poc ? (
          <Section title="Proof of concept" icon={<SquareTerminal className="size-4" aria-hidden />}>
            <CodeBlock code={poc} label="curl" copyLabel="Copy curl" maxHeight="12rem" />
            <p className="text-caption-1-regular text-subtle">
              Credentials are replaced by environment-variable placeholders such as <code className="font-mono">$CHAOS_TOKEN</code>. Only run this
              against systems you are authorised to test.
            </p>
            {mcp ? (
              <p className="text-caption-1-regular text-subtle">
                MCP servers hand out a session on <code className="font-mono">initialize</code>: send that request first and put the{" "}
                <code className="font-mono">Mcp-Session-Id</code> it returns in the header of this one.
              </p>
            ) : null}
          </Section>
        ) : null}

        {full.remediation ? (
          <Section title="How to fix it" icon={<Wrench className="size-4" aria-hidden />}>
            <div className="rounded-2xl bg-surface-2 px-4 py-3.5">
              <RichText text={full.remediation} />
            </div>
          </Section>
        ) : null}

        {full.references.length > 0 ? (
          <Section title="References" icon={<BookOpen className="size-4" aria-hidden />}>
            <ul className="space-y-1.5 text-body-regular">
              {full.references.map((r) => (
                <li key={r}>
                  <a href={r} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 break-all link">
                    {r}
                    <ExternalLink className="size-3 shrink-0" aria-hidden />
                  </a>
                </li>
              ))}
            </ul>
          </Section>
        ) : null}

        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 border-t border-line pt-5 text-body-2-regular sm:grid-cols-2">
          <Meta label="Rule">{full.rule_id}</Meta>
          <Meta label="Profile">{full.profile_id ?? "passive check"}</Meta>
          <Meta label="Detected">{formatDateTime(full.detected_at)}</Meta>
          <Meta label="Finding ID" copy={full.id}>
            {full.id}
          </Meta>
        </dl>
      </div>
    </Drawer>
  );
}

function Meta({ label, children, copy }: { label: string; children: ReactNode; copy?: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-caption-1-regular text-subtle">{label}</dt>
      <dd className="mt-0.5 flex items-center gap-1 font-mono text-body-2-regular break-all text-fg/90">
        {children}
        {copy ? <CopyButton text={copy} label={`Copy ${label.toLowerCase()}`} className="-my-1" /> : null}
      </dd>
    </div>
  );
}
