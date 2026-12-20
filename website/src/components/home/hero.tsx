import { ArrowRight, Bot, Check, GitPullRequest, PlugZap, ShieldCheck, type LucideIcon } from "lucide-react";
import Image from "next/image";
import Link from "next/link";

import { COMMANDS, DOCS, INSTALL_METHODS, LINKS, PRE_RELEASE_INSTALL, VERSION } from "@/lib/site";

import { BrowserFrame } from "../browser-frame";
import { ButtonLink, ExternalButton } from "../button";
import { Command } from "../command";
import { GitHubIcon } from "../icons";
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

export function Hero() {
  return (
    <section aria-labelledby="hero-title" className="relative isolate overflow-hidden">
      <div className="hero-glow pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
      <div className="grid-bg pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />

      <div className="container-page grid grid-cols-1 items-start gap-12 pt-14 pb-16 sm:pt-20 lg:grid-cols-2 lg:gap-12 lg:pt-20">
        <div>
          <Link
            href="/changelog/"
            className="group inline-flex items-center gap-2 rounded-full border border-brand-line bg-brand-soft/60 py-1 pr-3 pl-1 text-[13px] text-muted transition-colors hover:border-brand/60 hover:text-fg"
          >
            <span className="rounded-full bg-brand-solid px-2 py-0.5 font-mono text-[11px] font-semibold text-white">v{VERSION}</span>
            Now with MCP and LLM endpoint checks
            <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
          </Link>
          <h1 id="hero-title" className="mt-6 text-[2.5rem] leading-[1.08] font-semibold tracking-tight text-balance text-fg sm:text-[3.4rem]">
            The open-source security scanner <span className="brand-text">for the agentic era.</span>
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-pretty text-muted">
            AI agents write more of your API code, attackers automate their probes, and your app now exposes MCP servers and
            chat endpoints to models. Chaos Kitten tests all of it against the running app and reports only what it can
            show with a request, a response and a <code className="font-mono text-[0.9em] text-fg">curl</code> command.
          </p>
          <ul className="mt-8 grid grid-cols-1 gap-3 sm:grid-cols-2">
            {PILLARS.map(({ href, icon: Icon, title, body }) => (
              <li key={href}>
                <a
                  href={href}
                  className="group flex h-full gap-3 rounded-xl border border-line bg-surface/70 p-3.5 transition-colors hover:border-brand/50 hover:bg-surface"
                >
                  <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-brand-soft text-brand-strong">
                    <Icon className="size-4" aria-hidden="true" />
                  </span>
                  <span>
                    <span className="block text-sm font-semibold text-fg group-hover:text-brand-strong">{title}</span>
                    <span className="mt-1 block text-[13px] leading-5 text-muted">{body}</span>
                  </span>
                </a>
              </li>
            ))}
          </ul>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={DOCS.quickstart} size="lg">
              Get started <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
            <ExternalButton href={LINKS.repo} variant="secondary" size="lg">
              <GitHubIcon className="size-[18px]" /> View on GitHub
            </ExternalButton>
          </div>
          <ul className="mt-7 flex flex-wrap gap-x-5 gap-y-2 text-sm text-muted">
            {TRUST.map((item) => (
              <li key={item} className="flex items-center gap-1.5">
                <Check className="size-4 text-ok" aria-hidden="true" />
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
  "The HTML report of a scan of the bundled lab: risk score 99 of 100, 25 findings (4 critical, 12 high, 5 medium, 2 low, 2 info), 38 endpoints, 1,399 requests in 27.7 seconds, top categories MCP, data exposure, injection, misconfiguration, LLM and access control.";
