import { useQuery } from "@tanstack/react-query";
import { BookOpen, ChevronLeft, ChevronRight, ExternalLink, Microscope, ShieldCheck, SquareTerminal, Wrench } from "lucide-react";
import { useEffect, type ReactNode } from "react";

import { useApi } from "../../api/apiContext";
import type { Finding } from "../../api/types";
import { curlFromExchange } from "../../lib/curl";
import { formatDateTime } from "../../lib/format";
import { categoryLabel } from "../../lib/severity";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { CodeBlock } from "../ui/CodeBlock";
import { ConfidenceBadge } from "../ui/ConfidenceBadge";
import { CopyButton } from "../ui/CopyButton";
import { Drawer } from "../ui/Drawer";
import { MethodBadge } from "../ui/MethodBadge";
import { RichText } from "../ui/RichText";
import { SeverityBadge } from "../ui/SeverityBadge";
import { Skeleton } from "../ui/Spinner";
import { ExchangeViewer } from "./ExchangeViewer";

function Section({ title, icon, children, aside }: { title: string; icon: ReactNode; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="space-y-3">
      <div className="flex items-center gap-2">
        <span className="text-brand-strong">{icon}</span>
        <h3 className="text-sm font-semibold tracking-tight">{title}</h3>
        {aside ? <div className="ml-auto">{aside}</div> : null}
      </div>
      {children}
    </section>
  );
}

function cweUrl(cwe: string): string | null {
  const m = /^CWE-(\d+)$/i.exec(cwe);
  return m ? `https://cwe.mitre.org/data/definitions/${m[1] ?? ""}.html` : null;
}

function owaspUrl(owasp: string): string | null {
  if (/^API\d+:2023/i.test(owasp)) return "https://owasp.org/API-Security/editions/2023/en/0x11-t10/";
  if (/^A\d+:2021/i.test(owasp)) return "https://owasp.org/Top10/";
  return null;
}

function TagLink({ href, children }: { href: string | null; children: ReactNode }) {
  if (!href) return <Badge mono>{children}</Badge>;
  return (
    <a href={href} target="_blank" rel="noreferrer" className="rounded-md focus-visible:outline-2 focus-visible:outline-ring">
      <Badge mono className="hover:text-fg">
        {children}
        <ExternalLink className="size-3 opacity-60" aria-hidden />
      </Badge>
    </a>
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

  const highlight = [...full.evidence.matched, ...(full.payload && full.payload.length >= 3 ? [full.payload] : [])];
  const exchanges = full.evidence.exchanges;
  const poc = full.poc ?? (exchanges[0] ? curlFromExchange(exchanges[0]) : null);

  return (
    <Drawer
      open
      onClose={onClose}
      width="lg"
      title={full.title}
      subtitle={
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {full.method ? <MethodBadge method={full.method} /> : null}
          <span className="min-w-0 truncate font-mono text-[13px] text-fg/90">{full.path ?? "host-wide"}</span>
          {full.parameter ? (
            <span className="font-mono text-xs text-subtle">
              {full.location ?? "param"}: <span className="text-muted">{full.parameter}</span>
            </span>
          ) : null}
        </div>
      }
      header={
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <SeverityBadge severity={full.severity} size="md" />
          <span className="rounded-md bg-surface-2 px-2 py-1 ring-1 ring-line ring-inset">
            <ConfidenceBadge confidence={full.confidence} />
          </span>
          <Badge size="md">{categoryLabel(full.category)}</Badge>
          {full.cwe.map((c) => (
            <TagLink key={c} href={cweUrl(c)}>
              {c}
            </TagLink>
          ))}
          {full.owasp.map((o) => (
            <TagLink key={o} href={owaspUrl(o)}>
              {o}
            </TagLink>
          ))}
        </div>
      }
      footer={
        <div className="flex items-center justify-between gap-2">
          <Button size="sm" variant="ghost" disabled={!onPrev} onClick={onPrev ?? undefined} icon={<ChevronLeft className="size-4" aria-hidden />}>
            Previous
          </Button>
          {position ? (
            <span className="text-xs text-subtle tabular-nums">
              {position.index + 1} of {position.total}
              <span className="hidden sm:inline">
                {" "}
                · <kbd className="font-mono">[</kbd> <kbd className="font-mono">]</kbd> to step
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
        {full.description ? (
          <Section title="What the kitten found" icon={<Microscope className="size-4" aria-hidden />}>
            <RichText text={full.description} />
          </Section>
        ) : null}

        <Section title="Evidence" icon={<ShieldCheck className="size-4" aria-hidden />}>
          <div className="rounded-xl border border-line bg-surface-2/60 px-4 py-3">
            <RichText text={full.evidence.summary} />
            {full.evidence.matched.length > 0 ? (
              <div className="mt-3">
                <p className="mb-1.5 text-xs font-medium text-subtle">Matched</p>
                <ul className="flex flex-wrap gap-1.5">
                  {full.evidence.matched.map((m) => (
                    <li key={m}>
                      <mark className="rounded-md bg-sev-medium/25 px-1.5 py-0.5 font-mono text-[12px] break-all text-fg ring-1 ring-sev-medium/50">
                        {m}
                      </mark>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {full.payload ? (
              <div className="mt-3">
                <p className="mb-1.5 text-xs font-medium text-subtle">Payload</p>
                <div className="flex items-start gap-2">
                  <code className="min-w-0 flex-1 rounded-md bg-code px-2 py-1 font-mono text-[12px] break-all ring-1 ring-line">{full.payload}</code>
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
            />
          ))}
        </Section>

        {poc ? (
          <Section title="Proof of concept" icon={<SquareTerminal className="size-4" aria-hidden />}>
            <CodeBlock code={poc} label="curl" copyLabel="Copy curl" maxHeight="12rem" />
            <p className="text-xs text-subtle">
              Credentials are replaced by <code className="font-mono">$TOKEN</code>. Only run this against systems you are authorised to test.
            </p>
          </Section>
        ) : null}

        {full.remediation ? (
          <Section title="How to fix it" icon={<Wrench className="size-4" aria-hidden />}>
            <div className="rounded-xl border border-ok/25 bg-ok/6 px-4 py-3">
              <RichText text={full.remediation} />
            </div>
          </Section>
        ) : null}

        {full.references.length > 0 ? (
          <Section title="References" icon={<BookOpen className="size-4" aria-hidden />}>
            <ul className="space-y-1.5 text-sm">
              {full.references.map((r) => (
                <li key={r}>
                  <a href={r} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 break-all text-brand-strong hover:underline">
                    {r}
                    <ExternalLink className="size-3 shrink-0" aria-hidden />
                  </a>
                </li>
              ))}
            </ul>
          </Section>
        ) : null}

        <dl className="grid grid-cols-1 gap-x-6 gap-y-3 rounded-xl border border-line px-4 py-3.5 text-[13px] sm:grid-cols-2">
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
      <dt className="text-xs text-subtle">{label}</dt>
      <dd className="mt-0.5 flex items-center gap-1 font-mono text-[12.5px] break-all text-fg/90">
        {children}
        {copy ? <CopyButton text={copy} label={`Copy ${label.toLowerCase()}`} className="-my-1" /> : null}
      </dd>
    </div>
  );
}
