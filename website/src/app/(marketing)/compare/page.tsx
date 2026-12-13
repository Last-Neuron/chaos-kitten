import { ArrowRight, CircleCheck } from "lucide-react";
import type { Metadata } from "next";

import { ButtonLink } from "@/components/button";
import { PageHeader } from "@/components/page-header";
import { pageMetadata } from "@/lib/metadata";

export const metadata: Metadata = pageMetadata({
  title: "Compare",
  description:
    "How Chaos Kitten compares with OWASP ZAP, Schemathesis, RESTler, Nuclei, Akto, StackHawk and 42Crunch — and when to use each.",
  path: "/compare/",
});

type Tool = {
  name: string;
  kind: string;
  license: string;
  stronger: string;
  chaosKitten: string;
};

/** Source: the 1.0 positioning review. Keep claims about other tools conservative and factual. */
const TOOLS: readonly Tool[] = [
  {
    name: "OWASP ZAP",
    kind: "Web DAST with proxy, OpenAPI/GraphQL add-ons and an automation framework",
    license: "Open source (Apache-2.0)",
    stronger: "Breadth of rules, crawling and AJAX spidering, maturity, a huge community and official GitHub Actions.",
    chaosKitten:
      "API-first semantics: spec-derived baselines with differential checks and confidence levels, multi-identity authorization tests (BOLA, missing auth) out of the box, a lighter install (pip or one container, no JVM) and SARIF with stable fingerprints.",
  },
  {
    name: "Schemathesis",
    kind: "Property-based API testing from OpenAPI and GraphQL schemas",
    license: "Open source (MIT)",
    stronger: "Robustness and contract testing, schema-aware data generation, stateful testing via links and a mature CI story.",
    chaosKitten:
      "Security vulnerability classes — injection signatures, authorization, CORS, JWT, secrets and PII leaks — with remediation, CWE/OWASP IDs and a security report. Complementary: Schemathesis for correctness, Chaos Kitten for security.",
  },
  {
    name: "RESTler",
    kind: "Stateful REST API fuzzing (Microsoft Research)",
    license: "Open source (MIT)",
    stronger: "Deep stateful request sequences with producer–consumer inference; finds server errors and some resource bugs.",
    chaosKitten:
      "Easy install with no compile step, vulnerability-oriented findings, GraphQL and Postman input, plus HTML/SARIF reports and a local dashboard.",
  },
  {
    name: "Nuclei",
    kind: "Template-based scanner (ProjectDiscovery)",
    license: "Open source (MIT)",
    stronger: "Known-CVE and technology-fingerprint coverage, speed, and thousands of community templates.",
    chaosKitten:
      "Spec-aware injection points and benign baselines for custom APIs, business-logic and authorization checks across identities, and an API-specific report. It does not compete on CVE template count.",
  },
  {
    name: "Akto",
    kind: "API inventory from traffic plus a large YAML test library",
    license: "Open-source core + SaaS",
    stronger: "Traffic-based API discovery, a large test library and enterprise features.",
    chaosKitten: "Zero infrastructure — no database or server to deploy. Fully local and offline, a single CLI plus a local dashboard, CI-first.",
  },
  {
    name: "StackHawk",
    kind: "Developer-focused DAST service built on ZAP",
    license: "Commercial",
    stronger: "Polished hosted triage, enterprise support and broad protocol coverage.",
    chaosKitten: "Free and open source with no account or SaaS; scan data stays on your machine; checks are transparent and extensible.",
  },
  {
    name: "42Crunch",
    kind: "OpenAPI security audit, conformance scan and API firewall",
    license: "Commercial",
    stronger: "Static auditing of spec quality and security, with an IDE-first shift-left experience.",
    chaosKitten: "Active vulnerability detection against a running API, with request/response evidence. Free. It does not claim parity on spec auditing.",
  },
];

const PICK_CHAOS_KITTEN = [
  "You have an OpenAPI, Postman or GraphQL description of an API you own and want security findings, not just crashes.",
  "Authorization bugs (BOLA, missing auth, mass assignment) are your main worry and you can provide two test identities.",
  "You need a CI gate that is safe against staging: scope lock, non-destructive mode and request budgets by default.",
  "You want everything local — no account, no SaaS, optional AI with your own key or a local model.",
];

const PICK_SOMETHING_ELSE = [
  "Crawling a browser-based web application or testing through an intercepting proxy: use ZAP or Burp.",
  "Checking a fleet of hosts for known CVEs and exposed panels: use Nuclei.",
  "Contract and robustness testing of an API's behavior: use Schemathesis.",
  "Discovering undocumented APIs from production traffic: use a traffic-based inventory tool such as Akto.",
];

export default function ComparePage() {
  return (
    <>
      <PageHeader
        eyebrow="Compare"
        title="Honest comparisons, no FUD"
        lede="Chaos Kitten is a focused API security scanner. Here is where other tools are stronger, and where Chaos Kitten earns its place next to them."
      />

      <section aria-labelledby="table-title" className="container-page py-16">
        <h2 id="table-title" className="sr-only">
          Comparison table
        </h2>
        <div className="overflow-x-auto rounded-2xl border border-line bg-surface shadow-card">
          <table className="w-full min-w-[54rem] border-collapse text-left text-sm">
            <caption className="sr-only">How Chaos Kitten compares with other API and web security tools</caption>
            <thead>
              <tr className="border-b border-line bg-surface-2/70 text-xs tracking-wide text-subtle uppercase">
                <th scope="col" className="w-[22%] px-5 py-3.5 font-semibold">
                  Tool
                </th>
                <th scope="col" className="w-[34%] px-5 py-3.5 font-semibold">
                  Where it is stronger
                </th>
                <th scope="col" className="w-[44%] px-5 py-3.5 font-semibold text-brand-strong">
                  Where Chaos Kitten fits
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {TOOLS.map((tool) => (
                <tr key={tool.name} className="align-top">
                  <th scope="row" className="px-5 py-5 font-normal">
                    <span className="block font-semibold text-fg">{tool.name}</span>
                    <span className="mt-1 block text-[13px] leading-5 text-muted">{tool.kind}</span>
                    <span className="mt-2 inline-block rounded-full border border-line px-2 py-0.5 text-[11px] whitespace-nowrap text-subtle">{tool.license}</span>
                  </th>
                  <td className="px-5 py-5 leading-6 text-muted">{tool.stronger}</td>
                  <td className="px-5 py-5 leading-6 text-fg">{tool.chaosKitten}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-4 text-[13px] text-subtle">
          Descriptions of other tools reflect their public documentation as of December 2026. Corrections are welcome via a pull request.
        </p>
      </section>

      <section aria-labelledby="choose-title" className="container-page pb-24">
        <h2 id="choose-title" className="text-2xl font-semibold tracking-tight text-fg sm:text-3xl">
          Which one should you use?
        </h2>
        <div className="mt-8 grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="card p-6">
            <h3 className="font-semibold text-fg">Pick Chaos Kitten when…</h3>
            <ul className="mt-4 space-y-3">
              {PICK_CHAOS_KITTEN.map((item) => (
                <li key={item} className="flex gap-3 text-sm leading-6 text-muted">
                  <CircleCheck className="mt-0.5 size-5 shrink-0 text-ok" aria-hidden="true" />
                  {item}
                </li>
              ))}
            </ul>
          </div>
          <div className="card p-6">
            <h3 className="font-semibold text-fg">Reach for something else when…</h3>
            <ul className="mt-4 space-y-3">
              {PICK_SOMETHING_ELSE.map((item) => (
                <li key={item} className="flex gap-3 text-sm leading-6 text-muted">
                  <ArrowRight className="mt-0.5 size-5 shrink-0 text-subtle" aria-hidden="true" />
                  {item}
                </li>
              ))}
            </ul>
          </div>
        </div>
        <p className="mt-8 max-w-3xl text-muted">
          Many teams run more than one: a property-based tester for correctness, Chaos Kitten as the API security gate in CI,
          and a full web scanner or manual pentest before major releases.
        </p>
        <ButtonLink href="/docs/" className="mt-8">
          Get started <ArrowRight className="size-4" aria-hidden="true" />
        </ButtonLink>
      </section>
    </>
  );
}
