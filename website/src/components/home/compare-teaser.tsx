import { ArrowRight } from "lucide-react";
import Link from "next/link";

import { Section } from "../section";

const TOOLS = [
  {
    name: "Schemathesis",
    them: "Property-based testing for API correctness and contract conformance.",
    together: "Use it for robustness; use Chaos Kitten for security findings with evidence and remediation.",
  },
  {
    name: "OWASP ZAP",
    them: "Broad web DAST with crawling, a proxy and a huge rule set.",
    together: "Chaos Kitten is API-first: spec-derived baselines, multi-identity authorization tests, no JVM.",
  },
  {
    name: "Nuclei",
    them: "Fast template engine with a large community library of known CVEs and exposures.",
    together: "Chaos Kitten targets your own API's logic — BOLA, mass assignment, injection against baselines.",
  },
] as const;

export function CompareTeaser() {
  return (
    <Section
      id="compare"
      eyebrow="How it compares"
      title="Works alongside the tools you already use"
      lede="Chaos Kitten is not a replacement for a full web scanner or a property-based tester. It focuses on the security bugs specific to your API."
      className="border-y border-line bg-surface/40"
    >
      <ul className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-3">
        {TOOLS.map((tool) => (
          <li key={tool.name} className="card flex flex-col p-6">
            <h3 className="font-semibold text-fg">{tool.name}</h3>
            <p className="mt-2 text-sm leading-6 text-muted">{tool.them}</p>
            <p className="mt-4 border-t border-line pt-4 text-sm leading-6 text-fg">{tool.together}</p>
          </li>
        ))}
      </ul>
      <p className="mt-8">
        <Link href="/compare/" className="group font-medium text-brand-strong underline-offset-4 hover:underline">
          Compare with ZAP, Schemathesis, RESTler, Nuclei, Akto, StackHawk and 42Crunch
          <ArrowRight
            className="ml-1.5 inline size-4 align-[-3px] transition-transform group-hover:translate-x-0.5"
            aria-hidden="true"
          />
        </Link>
      </p>
    </Section>
  );
}
