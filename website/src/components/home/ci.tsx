import { ArrowRight, FileCode2, GitCompareArrows, GitPullRequest, Server, Target } from "lucide-react";
import Link from "next/link";

import { ACTION_WORKFLOW, COMMANDS, DOCKER, DOCS, LINKS, PRE_RELEASE_INSTALL, VERSION } from "@/lib/site";

import { CodeBlock } from "../code-block";
import { Command } from "../command";
import { Section } from "../section";

const POINTS = [
  {
    icon: FileCode2,
    title: "Findings in the pull request",
    body: "SARIF 2.1.0 goes to GitHub code scanning, so findings show up as alerts and pull request annotations. The reports are uploaded as an artifact, with a summary on the run page.",
  },
  {
    icon: Target,
    title: "Fails on what matters",
    body: "By default the check fails on a high or critical finding and leaves tentative findings out (fail-on, min-confidence).",
  },
  {
    icon: GitCompareArrows,
    title: "Spec diff for API changes",
    body: "chaos-kitten diff flags endpoints that lost authentication, new public endpoints and new privilege-like fields. With --scan it scans only what changed.",
  },
  {
    icon: GitPullRequest,
    title: "A gate for agent pull requests",
    body: "The agent-pr-gate example scans each pull request's preview deployment, REST API and MCP servers. Make it a required check.",
  },
] as const;

export function Ci() {
  return (
    <Section
      id="ci"
      eyebrow="Built for CI"
      title="Gate agent-authored pull requests"
      lede="Code from a coding agent gets the same review as everyone's, and a scan of the running change catches what a diff review misses: an endpoint without an authorization check, a tool that shells out. The official GitHub Action scans every pull request and fails the check on a real problem."
    >
      <div className="mt-14 grid grid-cols-1 items-start gap-10 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
        <div>
          <ul className="tiles space-y-7">
            {POINTS.map(({ icon: Icon, title, body }) => (
              <li key={title} className="flex gap-4">
                <span className="icon-tile">
                  <Icon className="size-5" aria-hidden="true" />
                </span>
                <div>
                  <h3 className="font-semibold text-fg">{title}</h3>
                  <p className="mt-1 text-sm leading-6 text-muted">{body}</p>
                </div>
              </li>
            ))}
          </ul>
          <div className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm font-medium">
            <Link href={DOCS.githubActions} className="group text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
              GitHub Actions guide
              <ArrowRight className="ml-1 inline size-4 align-[-3px] transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
            <a href={LINKS.agentPrGate} rel="noopener noreferrer" className="text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
              agent-pr-gate.yml
            </a>
            <Link href={DOCS.specDiff} className="text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
              Spec diff
            </Link>
          </div>
        </div>
        <div className="min-w-0">
          <CodeBlock code={ACTION_WORKFLOW} lang="yaml" title=".github/workflows/api-security.yml" dark />
          {PRE_RELEASE_INSTALL ? (
            <p className="mt-3 text-[13px] leading-5 text-muted">
              The <code className="font-mono text-fg">@v1</code> tag and the container image are published with the {VERSION} release, which is not out
              yet.
            </p>
          ) : null}
          <Command command={COMMANDS.specDiff} label="Copy spec diff command" className="mt-4" />
        </div>
      </div>

      <div className="mt-12 grid grid-cols-1 items-start gap-6 card p-6 lg:grid-cols-[minmax(0,0.8fr)_minmax(0,1.2fr)] lg:p-8">
        <div className="flex gap-4">
          <span className="icon-tile">
            <Server className="size-5" aria-hidden="true" />
          </span>
          <div>
            <h3 className="font-semibold text-fg">GitLab, Jenkins, Azure or any runner</h3>
            <p className="mt-1 text-sm leading-6 text-muted">
              Use the CLI or the container image <code className="font-mono text-[13px] text-fg">{DOCKER.image}</code>{" "}
              (linux/amd64 and arm64; see{" "}
              <Link href={`${DOCS.installation}#docker`} className="font-medium text-fg underline decoration-line-strong underline-offset-4 transition-colors hover:decoration-current">
                Docker
              </Link>
              ). Exit codes are stable: 0 clean, 1 findings at or above --fail-on, 2 usage or setup error, 3 incomplete scan or an endpoint without an answer.
            </p>
          </div>
        </div>
        <Command command={DOCKER.run} label="Copy docker run command" />
      </div>
    </Section>
  );
}
