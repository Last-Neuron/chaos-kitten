import { CircleCheck, FileSearch, FileText, Microscope, Split } from "lucide-react";
import Image from "next/image";

import { BENCHMARK, INPUT_FORMATS, LINKS, OUTPUT_FORMATS } from "@/lib/site";

import { Section } from "../section";

const STEPS = [
  {
    icon: FileSearch,
    title: "Read the spec",
    body: `${INPUT_FORMATS.join(", ")} specs, and the tool lists of MCP servers, become one model of endpoints, parameters and auth.`,
  },
  {
    icon: CircleCheck,
    title: "Record a benign baseline",
    body: "One valid request per endpoint, with example values from the spec, so the scanner knows what normal looks like.",
  },
  {
    icon: Split,
    title: "Attack and compare",
    body: "Payloads go only where they make sense. A signal that is also in the baseline is not a finding, and a status code alone is never more than info.",
  },
  {
    icon: FileText,
    title: "Report with evidence",
    body: `Findings are deduplicated and ranked, each with the exchange that proves it and a fix. ${OUTPUT_FORMATS.join(", ")}.`,
  },
] as const;

const EVIDENCE = [
  "The attack request and response, with the matched text highlighted",
  "A one-line summary of what the evidence shows",
  "A confidence: tentative, firm or certain",
  "CWE and OWASP ids, remediation and references",
  "A curl command that replays it, with credentials as environment-variable placeholders",
];

const STATS = [
  { value: `${BENCHMARK.found} of ${BENCHMARK.expected}`, label: "expected findings found", tone: "bg-tile-mint" },
  { value: String(BENCHMARK.falsePositives), label: `findings on ${BENCHMARK.controls} safe controls`, tone: "bg-tile-sky" },
  { value: String(BENCHMARK.findings), label: "findings in total", tone: "bg-tile-coral" },
  { value: `${BENCHMARK.requests.toLocaleString("en-US")} · ${BENCHMARK.durationSeconds} s`, label: "requests and time", tone: "bg-tile-lemon" },
] as const;

const FINDING_ALT =
  "An expanded critical finding in the HTML report: OS command injection in the MCP tool run_diagnostics on POST /mcp, with the description, the matched marker, the attack request with the payload highlighted, CWE-78 and the OWASP ids API8:2023 and A03:2021.";

export function HowItWorks() {
  return (
    <Section
      id="how-it-works"
      eyebrow="How it works"
      title="Low noise by design"
      lede="Chaos Kitten does not spray payloads and guess. It learns what a normal response looks like for each endpoint, then reports only what differs in a way that shows a vulnerability."
    >
      <ol className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        {STEPS.map(({ icon: Icon, title, body }, index) => (
          <li key={title} className="card p-6">
            <div className="flex items-center gap-3">
              <span className="flex size-8 items-center justify-center rounded-full bg-accent text-sm font-semibold text-on-accent" aria-hidden="true">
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
          <div className="flex items-center gap-2 text-fg">
            <Microscope className="size-5" aria-hidden="true" />
            <h3 className="text-xl font-semibold text-fg">Every finding comes with proof</h3>
          </div>
          <p className="mt-3 leading-7 text-muted">
            The HTML report is one self-contained file that works offline, in light and dark. A developer, or a coding
            agent, can act on a finding without re-running the scan.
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
        <div className="relative overflow-hidden rounded-[22px] border border-line bg-float">
          <Image
            src="/screenshots/report-finding.webp"
            alt={FINDING_ALT}
            width={2032}
            height={1664}
            sizes="(min-width: 1024px) 680px, 100vw"
            className="hidden h-auto w-full dark:block"
          />
          <Image
            src="/screenshots/report-finding-light.webp"
            alt={FINDING_ALT}
            width={2032}
            height={1664}
            sizes="(min-width: 1024px) 680px, 100vw"
            className="h-auto w-full dark:hidden"
          />
          <div className="pointer-events-none absolute inset-x-0 bottom-0 h-24 bg-gradient-to-t from-bg to-transparent" aria-hidden="true" />
        </div>
      </div>

      <div className="card mt-16 p-6 sm:p-8">
        <h3 className="font-semibold text-fg">
          Measured on the bundled lab: <code className="font-mono text-[0.92em]">chaos-kitten scan --demo</code>, default settings
        </h3>
        <dl className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {STATS.map(({ value, label, tone }) => (
            <div key={label} className={`tile flex flex-col-reverse justify-end p-5 ${tone}`}>
              <dt className="mt-1 text-sm text-muted">{label}</dt>
              <dd className="text-3xl font-semibold tracking-[-0.03em] text-fg">{value}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-6 max-w-3xl text-sm leading-6 text-muted">
          The Vulnerable Kitten Lab is a deliberately insecure REST API, MCP server and chat assistant with safe control
          endpoints and tools that must stay clean. {BENCHMARK.optInOnly} more expected findings need the opt-in stateful
          and race modes. A lab built for the scanner is not your API: these numbers show that the checks work, not how
          many real bugs a scan will find. CI scores a scan of the lab against{" "}
          <a href={LINKS.labGroundTruth} rel="noopener noreferrer" className="font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
            its ground truth
          </a>{" "}
          on every pull request.
        </p>
      </div>
    </Section>
  );
}
