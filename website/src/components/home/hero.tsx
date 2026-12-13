import { ArrowRight, Check } from "lucide-react";
import Image from "next/image";
import Link from "next/link";

import { COMMANDS, INSTALL_METHODS, LINKS, TAGLINE, VERSION } from "@/lib/site";

import { BrowserFrame } from "../browser-frame";
import { ButtonLink, ExternalButton } from "../button";
import { Command } from "../command";
import { GitHubIcon } from "../icons";
import { Terminal } from "../terminal";
import { QuickStart, QuickStartStep } from "./quick-start";

const TRUST = ["MIT licensed", "No account, no SaaS", "Works offline", "Python 3.10+"];

export function Hero() {
  return (
    <section aria-labelledby="hero-title" className="relative isolate overflow-hidden">
      <div className="hero-glow pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
      <div className="grid-bg pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />

      <div className="container-page grid grid-cols-1 items-center gap-12 pt-14 pb-16 sm:pt-20 lg:grid-cols-[minmax(0,1.1fr)_minmax(0,0.9fr)] lg:gap-14 lg:pt-24">
        <div>
          <Link
            href="/changelog/"
            className="group inline-flex items-center gap-2 rounded-full border border-brand-line bg-brand-soft/60 py-1 pr-3 pl-1 text-[13px] text-muted transition-colors hover:border-brand/60 hover:text-fg"
          >
            <span className="rounded-full bg-brand-solid px-2 py-0.5 font-mono text-[11px] font-semibold text-white">v{VERSION}</span>
            Rebuilt for 1.0: safe by default, AI optional
            <ArrowRight className="size-3.5 transition-transform group-hover:translate-x-0.5" aria-hidden="true" />
          </Link>
          <h1 id="hero-title" className="mt-6 text-[2.6rem] leading-[1.08] font-semibold tracking-tight text-balance text-fg sm:text-6xl">
            Find the holes in your API <span className="brand-text">before attackers do.</span>
          </h1>
          <p className="mt-6 max-w-xl text-lg leading-8 text-pretty text-muted">{TAGLINE}</p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href="/docs/" size="lg">
              Get started <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
            <ExternalButton href={LINKS.repo} variant="secondary" size="lg">
              <GitHubIcon className="size-[18px]" /> View on GitHub
            </ExternalButton>
          </div>
          <ul className="mt-8 flex flex-wrap gap-x-5 gap-y-2 text-sm text-muted">
            {TRUST.map((item) => (
              <li key={item} className="flex items-center gap-1.5">
                <Check className="size-4 text-ok" aria-hidden="true" />
                {item}
              </li>
            ))}
          </ul>
        </div>

        <QuickStart methods={INSTALL_METHODS}>
          <QuickStartStep n={2} title="Start the bundled vulnerable lab">
            <Command command={COMMANDS.demoLab} label="Copy demo lab command" className="mt-2" />
            <p className="mt-2 text-[13px] leading-5 text-muted">
              Serves the intentionally vulnerable Vulnerable Kitten Lab on 127.0.0.1:5000. Needs the demo extra:{" "}
              <code className="font-mono text-[12px] text-fg">{COMMANDS.installDemo}</code>
            </p>
          </QuickStartStep>
          <QuickStartStep n={3} title="Scan it in another terminal">
            <Command command={COMMANDS.scanDemo} label="Copy demo scan command" className="mt-2" />
            <p className="mt-2 text-[13px] leading-5 text-muted">Writes HTML, JSON, Markdown and SARIF reports to ./chaos-kitten-reports.</p>
          </QuickStartStep>
        </QuickStart>
      </div>

      <div className="container-page pb-12 sm:pb-14">
        <div className="relative lg:pb-16">
          <BrowserFrame url="reports/chaos-kitten-report.html" className="lg:ml-auto lg:w-[84%]">
            <Image
              src="/screenshots/report-overview.webp"
              alt="Chaos Kitten HTML report for a sample API: a risk score of 96 out of 100, a severity distribution of 2 critical, 6 high, 2 medium, 4 low and 2 info findings, top categories, and scan warnings."
              width={2880}
              height={1800}
              sizes="(min-width: 1152px) 920px, 100vw"
              className="h-auto w-full"
              loading="eager"
              fetchPriority="high"
            />
          </BrowserFrame>
          <Terminal className="mt-6 lg:absolute lg:bottom-0 lg:left-0 lg:mt-0 lg:w-[min(36rem,52%)]" />
        </div>
      </div>
    </section>
  );
}
