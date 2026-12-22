import { ArrowRight, Bot, Check, GitPullRequest, PlugZap, ShieldCheck, type LucideIcon } from "lucide-react";
import Image from "next/image";

import { COMMANDS, DOCS, INSTALL_METHODS, LINKS, PRE_RELEASE_INSTALL, VERSION } from "@/lib/site";

import { BrowserFrame } from "../browser-frame";
import { ButtonLink, ExternalButton } from "../button";
import { Command } from "../command";
import { GitHubIcon } from "../icons";
import { Kitten } from "../kitten";
import { Terminal } from "../terminal";
import { QuickStart, QuickStartStep } from "./quick-start";

/** The four things the product does, each linking to its section below. */
const PILLARS: ReadonlyArray<{ href: string; icon: LucideIcon; title: string; body: string }> = [
  {
    href: "#features",
    icon: ShieldCheck,
    title: "Catches what AI-written APIs ship",
    body: "Broken authorization, injection, misconfiguration and leaks, each proven with a request and a response.",
  },
  {
    href: "#ci",
    icon: GitPullRequest,
    title: "Gates agent-authored pull requests",
    body: "A GitHub Action with SARIF for code scanning and a spec diff that flags weakened auth.",
  },
  {
    href: "#coding-agents",
    icon: Bot,
    title: "Runs inside your coding agent",
    body: "Claude Code, Cursor or VS Code scan, fix and re-scan, only on targets you allow.",
  },
  {
    href: "#agent-surface",
    icon: PlugZap,
    title: "Tests MCP servers and LLM endpoints",
    body: "Tool poisoning, unauthenticated MCP, dangerous tools, prompt injection and system-prompt leaks.",
  },
];

const TRUST = ["MIT licensed", "No account, no cloud", "Deterministic, works offline", "AI optional"];

/** The severity counts of the lab run shown in the terminal and the report screenshot below. */
const SEVERITIES = [
  { label: "Critical", count: 4, tone: "bg-[#f79aa6]" },
  { label: "High", count: 12, tone: "bg-[#fbbc8b]" },
  { label: "Medium", count: 5, tone: "bg-[#f6dd80]" },
  { label: "Low", count: 2, tone: "bg-[#afd0f6]" },
] as const;

/** The kitten on top of a scan result, as in the dashboard. */
function LabResult() {
  return (
    <figure className="mx-auto w-full max-w-md lg:max-w-none">
      <Kitten className="relative z-10 mx-auto -mb-[2.6%] w-[74%]" priority />
      <div className="card p-4 backdrop-blur-xl sm:p-5">
        <ul className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {SEVERITIES.map(({ label, count, tone }) => (
            <li key={label} className={`tile p-4 ${tone}`}>
              <span className="block text-sm font-semibold">{label}</span>
              <span className="mt-1 block text-4xl leading-none font-semibold tracking-tight">{count}</span>
            </li>
          ))}
        </ul>
        <figcaption className="mt-4 text-sm leading-5 text-muted">
          What one scan of the bundled, deliberately broken lab knocks over in under 30 seconds.
        </figcaption>
      </div>
    </figure>
  );
}

export function Hero() {
  return (
    <section aria-labelledby="hero-title">
      <div className="container-page grid grid-cols-1 items-center gap-12 pt-14 sm:pt-20 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)]">
        <div>
          <h1
            id="hero-title"
            className="text-[2.75rem] leading-[1.03] font-semibold tracking-[-0.03em] text-balance text-fg sm:text-[3.75rem] xl:text-[4.25rem]"
          >
            The open-source security scanner for the agentic era.
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-pretty text-muted">
            AI agents write more of your API code, attackers automate their probes, and your app now exposes MCP servers and
            chat endpoints to models. Chaos Kitten tests all of it against the running app and reports only what it can show
            with a request, a response and a <code className="font-mono text-[0.9em] text-fg">curl</code> command.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={DOCS.quickstart} size="lg">
              Get started <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
            <ExternalButton href={LINKS.repo} variant="secondary" size="lg">
              <GitHubIcon className="size-[18px]" /> View on GitHub
            </ExternalButton>
          </div>
        </div>
        <LabResult />
      </div>

      <div className="container-page grid grid-cols-1 items-start gap-12 pt-14 pb-16 lg:grid-cols-2">
        <div>
          <h2 className="text-2xl font-semibold tracking-tight">One tool, four jobs</h2>
          <ul className="mt-5 divide-y divide-line border-y border-line">
            {PILLARS.map(({ href, icon: Icon, title, body }) => (
              <li key={href}>
                <a href={href} className="group flex gap-4 py-4">
                  <Icon className="mt-0.5 size-5 shrink-0 text-subtle transition-colors group-hover:text-fg" aria-hidden="true" />
                  <span className="min-w-0 flex-1">
                    <span className="block font-medium text-fg">{title}</span>
                    <span className="mt-0.5 block text-[15px] leading-6 text-muted">{body}</span>
                  </span>
                  <ArrowRight className="mt-1 size-4 shrink-0 text-subtle transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
          <ul className="mt-6 flex flex-wrap gap-x-5 gap-y-2 text-sm text-muted">
            {TRUST.map((item) => (
              <li key={item} className="flex items-center gap-1.5">
                <Check className="size-4 text-fg" aria-hidden="true" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <QuickStart
          methods={INSTALL_METHODS}
          preRelease={
            PRE_RELEASE_INSTALL ? { text: `${VERSION} is not on PyPI yet. Until it is, install from a clone:`, command: PRE_RELEASE_INSTALL } : null
          }
        >
          <QuickStartStep n={2} title="Start the bundled vulnerable lab">
            <Command command={COMMANDS.demoLab} label="Copy demo lab command" className="mt-2" />
            <p className="mt-2 text-[13px] leading-5 text-muted">
              A deliberately insecure REST API, MCP server and chat assistant on 127.0.0.1:5000, from the{" "}
              <code className="font-mono text-[12px] text-fg">demo</code> extra.
            </p>
          </QuickStartStep>
          <QuickStartStep n={3} title="Scan it in another terminal">
            <Command command={COMMANDS.scanDemo} label="Copy demo scan command" className="mt-2" />
            <p className="mt-2 text-[13px] leading-5 text-muted">
              About half a minute. Writes an HTML and a JSON report to ./chaos-kitten-reports.
            </p>
          </QuickStartStep>
        </QuickStart>
      </div>

      <div className="container-page pb-12 sm:pb-14">
        <div className="relative lg:pb-36">
          <BrowserFrame url="chaos-kitten-reports/chaos-kitten-report.html" className="lg:ml-auto lg:w-[80%]">
            <Image
              src="/screenshots/report-overview.webp"
              alt={REPORT_ALT}
              width={2880}
              height={1800}
              sizes="(min-width: 1152px) 870px, 100vw"
              className="hidden h-auto w-full dark:block"
              loading="eager"
              fetchPriority="high"
            />
            <Image
              src="/screenshots/report-overview-light.webp"
              alt={REPORT_ALT}
              width={2880}
              height={1800}
              sizes="(min-width: 1152px) 870px, 100vw"
              className="h-auto w-full dark:hidden"
            />
          </BrowserFrame>
          <Terminal className="mt-6 lg:absolute lg:bottom-0 lg:left-0 lg:mt-0 lg:w-max lg:max-w-full" />
        </div>
      </div>
    </section>
  );
}

const REPORT_ALT =
  "The HTML report of a scan of the bundled lab: risk score 100 of 100, 27 findings (4 critical, 14 high, 5 medium, 2 low, 2 info), 40 endpoints, 1,418 requests in 28.1 seconds, top categories MCP, data exposure, injection, misconfiguration, LLM and access control.";
