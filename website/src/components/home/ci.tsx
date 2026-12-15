import { FileCode2, FileText, Server, Target } from "lucide-react";

import { ACTION_WORKFLOW } from "@/lib/site";

import { CodeBlock } from "../code-block";
import { Section } from "../section";

const POINTS = [
  {
    icon: FileCode2,
    title: "SARIF 2.1.0 for GitHub code scanning",
    body: "Findings appear as code-scanning alerts with stable fingerprints, so they don't churn between runs.",
  },
  {
    icon: FileText,
    title: "JUnit, JSON and a Markdown job summary",
    body: "Feed test dashboards, post the summary on the run page, keep the HTML report as an artifact.",
  },
  {
    icon: Target,
    title: "Fail on what matters",
    body: "--fail-on high exits 1 only at or above the severity you choose; --min-confidence firm keeps tentative findings out of the gate.",
  },
  {
    icon: Server,
    title: "Runs anywhere",
    body: "The same CLI and container work in GitLab CI, Jenkins or any runner. Exit codes: 0 clean, 1 findings, 2 config error, 3 incomplete scan.",
  },
] as const;

export function Ci() {
  return (
    <Section
      id="ci"
      eyebrow="Built for CI"
      title="A security gate on every pull request"
      lede="The official GitHub Action installs the scanner, runs it against your API and uploads results to code scanning."
      className="border-y border-line bg-surface/40"
    >
      <div className="mt-14 grid grid-cols-1 items-start gap-10 lg:grid-cols-2">
        <ul className="space-y-7">
          {POINTS.map(({ icon: Icon, title, body }) => (
            <li key={title} className="flex gap-4">
              <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-brand-soft text-brand-strong">
                <Icon className="size-4" aria-hidden="true" />
              </span>
              <div>
                <h3 className="font-semibold text-fg">{title}</h3>
                <p className="mt-1 text-sm leading-6 text-muted">{body}</p>
              </div>
            </li>
          ))}
        </ul>
        <CodeBlock code={ACTION_WORKFLOW} lang="yaml" title=".github/workflows/api-security.yml" dark className="shadow-float" />
      </div>
    </Section>
  );
}
