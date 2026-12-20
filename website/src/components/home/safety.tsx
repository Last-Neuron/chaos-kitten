import { Crosshair, EyeOff, Gauge, ScrollText, ShieldCheck, Timer } from "lucide-react";
import Link from "next/link";

import { DOCS, SAFETY_CONFIG } from "@/lib/site";

import { CodeBlock } from "../code-block";
import { Section } from "../section";

/** The README's "Safe by default" table and docs/guides/scope-and-safety.md. */
const GUARDS = [
  {
    icon: Crosshair,
    title: "Scope lock",
    body: "Requests go only to the target host and the hosts you list. Cloud metadata addresses are always blocked, and every redirect and spec download is checked too.",
  },
  {
    icon: ShieldCheck,
    title: "Non-destructive mode",
    body: "On by default: no DELETE or PURGE, no operations named like delete, cancel or reset, and MCP tools only when annotated read-only. POST, PUT and PATCH with payloads are still sent, so use staging.",
  },
  {
    icon: Timer,
    title: "Request and time budgets",
    body: "A hard budget of 10,000 requests per scan and an optional time limit stop runaway scans.",
  },
  {
    icon: Gauge,
    title: "Rate limiting",
    body: "10 requests per second per host and 5 in flight by default. On 429 or 503 the host is paused, honouring Retry-After.",
  },
  {
    icon: ScrollText,
    title: "Audit log and dry run",
    body: "Every request sent or refused is recorded in the scan's audit.jsonl. --dry-run builds and logs every attack request without sending it.",
  },
  {
    icon: EyeOff,
    title: "Credential redaction",
    body: "Credentials are redacted in reports and the audit log. Payloads and response excerpts are kept as evidence, so treat reports as sensitive.",
  },
] as const;

export function Safety() {
  return (
    <Section
      id="safety"
      eyebrow="Safe by default"
      title="Point it at staging without holding your breath"
      lede="A security tool should not be the incident. Chaos Kitten's defaults are conservative, and loosening them is always explicit."
      className="border-y border-line bg-surface/40"
    >
      <div className="mt-14 grid grid-cols-1 gap-10 lg:grid-cols-[minmax(0,1.15fr)_minmax(0,0.85fr)]">
        <ul className="grid grid-cols-1 gap-x-8 gap-y-9 sm:grid-cols-2">
          {GUARDS.map(({ icon: Icon, title, body }) => (
            <li key={title}>
              <span className="flex size-10 items-center justify-center rounded-xl border border-line bg-surface text-brand-strong shadow-card">
                <Icon className="size-5" aria-hidden="true" />
              </span>
              <h3 className="mt-4 font-semibold text-fg">{title}</h3>
              <p className="mt-1.5 text-sm leading-6 text-muted">{body}</p>
            </li>
          ))}
        </ul>
        <div>
          <CodeBlock code={SAFETY_CONFIG} lang="yaml" title="chaos-kitten.yaml" />
          <p className="mt-3 text-sm leading-6 text-muted">
            Only scan systems you own or are explicitly authorized to test.{" "}
            <Link href={DOCS.scopeAndSafety} className="font-medium text-brand-strong underline-offset-4 hover:underline">
              What non-destructive mode does and does not prevent
            </Link>
            .
          </p>
        </div>
      </div>
    </Section>
  );
}
