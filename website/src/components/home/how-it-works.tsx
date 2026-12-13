import { CircleCheck, FileSearch, FileText, Microscope, Split } from "lucide-react";
import Image from "next/image";

import { INPUT_FORMATS } from "@/lib/site";

import { Section } from "../section";

const STEPS = [
  {
    icon: FileSearch,
    title: "Ingest the spec",
    body: `${INPUT_FORMATS.join(", ")} (SDL or introspection) become one model of endpoints, parameters and auth.`,
  },
  {
    icon: CircleCheck,
    title: "Record a benign baseline",
    body: "One valid request per endpoint, with realistic example values, for each identity you configure.",
  },
  {
    icon: Split,
    title: "Attack with differential oracles",
    body: "Payloads go only where they make sense, and every response is compared with its baseline. A status code alone is never more than info.",
  },
  {
    icon: FileText,
    title: "Report with evidence",
    body: "Findings are deduplicated and ranked, with the exchange that proves them, a confidence level and a fix.",
  },
] as const;

const EVIDENCE = [
  "The attack request and response, with the matched bytes highlighted",
  "What changed versus the baseline, in one sentence",
  "Confidence: tentative, firm or certain",
  "CWE and OWASP IDs, remediation and references",
  "A copy-paste curl PoC with credentials as placeholders",
];

export function HowItWorks() {
  return (
    <Section
      id="how-it-works"
      eyebrow="How it works"
      title="Low noise by design"
      lede="Chaos Kitten does not spray payloads and guess. It learns what normal looks like for each endpoint, then reports only what differs in a way that proves a vulnerability."
      className="border-y border-line bg-surface/40"
    >
      <ol className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {STEPS.map(({ icon: Icon, title, body }, index) => (
          <li key={title} className="relative rounded-2xl border border-line bg-bg p-6">
            <div className="flex items-center gap-3">
              <span className="flex size-9 items-center justify-center rounded-lg bg-brand-solid text-sm font-semibold text-white" aria-hidden="true">
                {index + 1}
              </span>
              <Icon className="size-5 text-subtle" aria-hidden="true" />
            </div>
            <h3 className="mt-5 font-semibold text-fg">
              <span className="sr-only">Step {index + 1}: </span>
              {title}
            </h3>
            <p className="mt-2 text-sm leading-6 text-muted">{body}</p>
          </li>
        ))}
      </ol>

      <div className="mt-16 grid grid-cols-1 items-center gap-12 lg:grid-cols-[minmax(0,0.75fr)_minmax(0,1.25fr)]">
        <div>
          <div className="flex items-center gap-2 text-brand-strong">
            <Microscope className="size-5" aria-hidden="true" />
            <h3 className="text-xl font-semibold text-fg">Every finding ships with proof</h3>
          </div>
          <p className="mt-3 leading-7 text-muted">
            The report is a single self-contained HTML file — no CDN, works offline, light and dark — that a developer can
            act on without re-running anything.
          </p>
          <ul className="mt-6 space-y-3">
            {EVIDENCE.map((item) => (
              <li key={item} className="flex gap-3 text-[15px] leading-6 text-fg">
                <CircleCheck className="mt-0.5 size-5 shrink-0 text-ok" aria-hidden="true" />
                {item}
              </li>
            ))}
          </ul>
        </div>
        <div className="relative overflow-hidden rounded-2xl border border-line-strong shadow-float">
          <Image
            src="/screenshots/report-finding.webp"
            alt="An expanded critical finding in the HTML report: OS command injection on POST /api/v1/tools/ping, with the description, evidence, the attack request and response with the marker highlighted, and a curl proof of concept."
            width={2032}
            height={1664}
            sizes="(min-width: 1024px) 680px, 100vw"
            className="h-auto w-full"
          />
          <div className="pointer-events-none absolute inset-x-0 bottom-0 h-24 bg-gradient-to-t from-[#0c0a12] to-transparent" aria-hidden="true" />
        </div>
      </div>
    </Section>
  );
}
