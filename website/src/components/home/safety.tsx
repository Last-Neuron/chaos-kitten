import { Crosshair, EyeOff, Gauge, ScrollText, ShieldCheck, Timer } from "lucide-react";

import { SAFETY_CONFIG } from "@/lib/site";

import { CodeBlock } from "../code-block";
import { Section } from "../section";

const GUARDS = [
  {
    icon: Crosshair,
    title: "Scope lock",
    body: "Requests go only to the target host and hosts you allow. Cloud-metadata addresses are always blocked and every redirect hop is re-checked.",
  },
  {
    icon: ShieldCheck,
    title: "Non-destructive mode",
    body: "On by default: no DELETE requests and no payloads that modify or destroy data. Exclude paths such as /logout by glob.",
  },
  {
    icon: Timer,
    title: "Request & time budgets",
    body: "A hard request budget (10,000 by default) and an optional time limit stop runaway scans.",
  },
  {
    icon: Gauge,
    title: "Rate limiting",
    body: "A per-host token bucket and bounded concurrency. Backs off on 429 and 503 and honours Retry-After.",
  },
  {
    icon: ScrollText,
    title: "Audit log",
    body: "Every request the scanner sends is recorded, so you can show exactly what was tested — or use --dry-run to send nothing.",
  },
  {
    icon: EyeOff,
    title: "Secret redaction",
    body: "Authorization headers, cookies, tokens and configured secrets are redacted in reports, logs and AI prompts.",
  },
] as const;

export function Safety() {
  return (
    <Section
      id="safety"
      eyebrow="Safe by default"
      title="Point it at staging without holding your breath"
      lede="A security tool should not be the incident. Chaos Kitten's defaults are conservative, and loosening them is always explicit."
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
          <p className="mt-3 text-sm text-muted">
            Only scan systems you own or are explicitly authorized to test.
          </p>
        </div>
      </div>
    </Section>
  );
}
