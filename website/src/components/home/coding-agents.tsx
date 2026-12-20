import { ArrowRight, FileWarning, Lock, ShieldCheck } from "lucide-react";
import Link from "next/link";

import { COMMANDS, DOCS, LINKS, MCP_CLIENT_CONFIG, MCP_TOOLS } from "@/lib/site";

import { CodeBlock } from "../code-block";
import { Command } from "../command";
import { Section } from "../section";

/** The scan, fix, re-scan loop of docs/guides/coding-agents.md. */
const LOOP = [
  "The agent starts the API it is building, for example on 127.0.0.1:8000.",
  "It calls scan_api with the target and the spec file.",
  "It reads each finding with get_finding: evidence, remediation and a curl reproduction.",
  "It fixes the code and calls scan_api again to confirm the fix.",
  "It opens the pull request when the scan is clean, or explains why a finding is a false positive.",
];

const GUARDS = [
  {
    icon: Lock,
    title: "You set the targets",
    body: "Agents can scan loopback and private-network targets only, unless you pass --allow-target on the chaos-kitten mcp command line. Tool arguments cannot widen that. Every connection is checked again, so DNS rebinding cannot redirect a scan.",
  },
  {
    icon: ShieldCheck,
    title: "Safe by default",
    body: "Destructive checks need --allow-destructive from you and destructive=true from the agent. Each scan has a request budget (5,000) and a time limit (600 s). Spec and config files are read only from the workspace, never from hidden files such as .env.",
  },
  {
    icon: FileWarning,
    title: "Output that resists prompt injection",
    body: "Text from the scanned app (paths, titles, response bodies) is returned only in fields named untrusted_target_data, with control and hidden Unicode characters removed and lengths capped, and a note that it is data, not instructions.",
  },
] as const;

export function CodingAgents() {
  return (
    <Section
      id="coding-agents"
      eyebrow="Inside your coding agent"
      title="Scan, fix and re-scan before the pull request"
      className="border-y border-line bg-surface/40"
      lede={
        <>
          <code className="rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[0.9em] text-fg">chaos-kitten mcp</code> is an
          MCP server. Claude Code, Cursor, VS Code and other MCP clients can scan the API they are building, read the
          evidence, fix the code and confirm the fix. The engine is the same deterministic one as the CLI, and it sends
          nothing to an LLM provider.
        </>
      }
    >
      <div className="mt-14 grid grid-cols-1 items-start gap-10 lg:grid-cols-2">
        <div className="min-w-0">
          <p className="text-sm font-medium text-fg">Add it to Claude Code</p>
          <Command command={COMMANDS.claudeMcpAdd} label="Copy claude mcp add command" className="mt-2" />
          <p className="mt-2 text-[13px] leading-5 text-muted">
            Needs the <code className="font-mono text-[12px] text-fg">mcp</code> extra (in the quick-start install). With{" "}
            <code className="font-mono text-[12px] text-fg">--scope project</code> it writes this{" "}
            <code className="font-mono text-[12px] text-fg">.mcp.json</code>. Cursor and VS Code start the same command; their
            config files are in the guide.
          </p>
          <CodeBlock code={MCP_CLIENT_CONFIG} lang="json" title=".mcp.json" className="mt-4" />
          <p className="mt-6 text-sm font-medium text-fg">Tools the agent gets</p>
          <ul className="mt-3 flex flex-wrap gap-2" aria-label="MCP tools">
            {MCP_TOOLS.map((tool) => (
              <li key={tool} className="rounded-lg border border-line bg-surface px-2.5 py-1 font-mono text-[12.5px] text-fg">
                {tool}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3 className="font-semibold text-fg">The loop</h3>
          <ol className="mt-4 space-y-3">
            {LOOP.map((step, index) => (
              <li key={step} className="grid grid-cols-[1.75rem_1fr] gap-x-3 text-[15px] leading-6 text-muted">
                <span
                  className="flex size-7 items-center justify-center rounded-full bg-brand-soft text-xs font-semibold text-brand-strong"
                  aria-hidden="true"
                >
                  {index + 1}
                </span>
                <span className="pt-0.5">{step}</span>
              </li>
            ))}
          </ol>
          <p className="mt-5 text-sm leading-6 text-muted">
            Scans started by an agent appear in <code className="font-mono text-[13px] text-fg">{COMMANDS.serve}</code> next
            to your own. To make the agent follow the loop, add the{" "}
            <a href={LINKS.agentExamples} rel="noopener noreferrer" className="font-medium text-brand-strong underline-offset-4 hover:underline">
              ready-made instructions
            </a>{" "}
            to its CLAUDE.md or AGENTS.md.
          </p>
        </div>
      </div>

      <ul className="mt-14 grid grid-cols-1 gap-4 md:grid-cols-3">
        {GUARDS.map(({ icon: Icon, title, body }) => (
          <li key={title} className="card p-6">
            <span className="flex size-10 items-center justify-center rounded-xl border border-brand-line bg-brand-soft text-brand-strong">
              <Icon className="size-5" aria-hidden="true" />
            </span>
            <h3 className="mt-4 font-semibold text-fg">{title}</h3>
            <p className="mt-2 text-sm leading-6 text-muted">{body}</p>
          </li>
        ))}
      </ul>
      <div className="mt-8 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <Command command={COMMANDS.mcpAllowTarget} label="Copy allow-target command" className="sm:max-w-xl sm:flex-1" />
        <Link href={DOCS.codingAgents} className="group shrink-0 font-medium text-brand-strong underline-offset-4 hover:underline">
          Set up Claude Code, Cursor or VS Code
          <ArrowRight className="ml-1.5 inline size-4 align-[-3px] transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
        </Link>
      </div>
    </Section>
  );
}
