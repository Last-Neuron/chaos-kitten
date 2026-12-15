import { ArrowRight } from "lucide-react";

import { COMMANDS, LINKS } from "@/lib/site";

import { ButtonLink, ExternalButton } from "../button";
import { Command } from "../command";
import { GitHubIcon } from "../icons";
import { LogoMark } from "../logo";

export function FinalCta() {
  return (
    <section aria-labelledby="cta-title" className="pb-24">
      <div className="container-page">
        <div className="relative isolate overflow-hidden rounded-3xl border border-brand-line bg-surface px-6 py-14 text-center shadow-float sm:px-12 sm:py-20">
          <div className="hero-glow pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
          <div className="grid-bg pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
          <LogoMark size={72} className="mx-auto" lazy />
          <h2 id="cta-title" className="mx-auto mt-6 max-w-2xl text-3xl font-semibold tracking-tight text-balance text-fg sm:text-4xl">
            Let the kitten knock things off your API&apos;s table — before someone else does.
          </h2>
          <p className="mx-auto mt-4 max-w-xl text-lg text-muted">Install it, scan the bundled lab, then point it at your staging API.</p>
          <div className="mx-auto mt-8 grid grid-cols-1 max-w-md gap-2 text-left">
            <Command command={COMMANDS.install} label="Copy install command" />
            <Command command={COMMANDS.init} label="Copy init command" comment="# writes chaos-kitten.yaml" />
            <Command command={COMMANDS.scanConfig} label="Copy scan command" />
          </div>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <ButtonLink href="/docs/" size="lg">
              Read the docs <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
            <ExternalButton href={LINKS.repo} variant="secondary" size="lg">
              <GitHubIcon className="size-[18px]" /> Star on GitHub
            </ExternalButton>
          </div>
        </div>
      </div>
    </section>
  );
}
