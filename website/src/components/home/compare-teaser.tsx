import { ArrowRight } from "lucide-react";
import Link from "next/link";

import { Section } from "../section";

/** docs/project/comparison.md, shortened. */
const TOOLS = [
  {
    name: "OWASP ZAP and Burp Suite",
    them: "Broad web app coverage, crawling and a manual testing proxy.",
    together: "Chaos Kitten is API-first: injection points and baselines come from the spec, and authorization tests with two identities work out of the box.",
  },
  {
    name: "Schemathesis",
    them: "Crashes, schema violations and contract bugs, found with generated data.",
    together: "Complementary: Schemathesis for correctness, Chaos Kitten for security findings with evidence, CWE and OWASP ids.",
  },
  {
    name: "garak and promptfoo",
    them: "Red-teaming a language model itself, with many attack families.",
    together: "Chaos Kitten's prompt-injection check is one deterministic, low-noise test of your API endpoint, not a model evaluation.",
  },
] as const;

export function CompareTeaser() {
  return (
    <Section
      id="compare"
      eyebrow="How it compares"
      title="Works alongside the tools you already use"
      lede="Chaos Kitten does not replace a full web scanner, a property-based tester or an LLM red-teaming tool. It runs spec-driven security checks of your own APIs and their MCP and LLM endpoints."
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
        <Link href="/compare/" className="group font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
          Where ZAP, Schemathesis, RESTler, Nuclei, Akto, StackHawk and 42Crunch are the better choice
          <ArrowRight
            className="ml-1.5 inline size-4 align-[-3px] transition-transform group-hover:translate-x-0.5"
            aria-hidden="true"
          />
        </Link>
      </p>
    </Section>
  );
}
