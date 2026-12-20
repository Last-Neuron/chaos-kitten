import { ArrowUpRight } from "lucide-react";
import Link from "next/link";

import { FOOTER_NAV, LINKS, ORG_URL, VERSION } from "@/lib/site";

import { GitHubIcon } from "./icons";
import { LogoMark } from "./logo";
import { SiteLink } from "./site-link";

export function SiteFooter() {
  return (
    <footer className="border-t border-line bg-surface/40">
      <div className="container-page grid grid-cols-1 gap-10 py-14 md:grid-cols-[1.4fr_repeat(3,1fr)]">
        <div className="max-w-xs">
          <Link href="/" className="inline-flex items-center gap-2.5 rounded-lg" aria-label="Chaos Kitten home">
            <LogoMark size={36} lazy />
            <span className="font-semibold tracking-tight">Chaos Kitten</span>
          </Link>
          <p className="mt-4 text-sm leading-6 text-muted">
            Open-source security scanner for APIs, MCP servers and LLM endpoints. Deterministic, safe by default, AI optional.
          </p>
          <a
            href={LINKS.repo}
            rel="noopener noreferrer"
            className="mt-5 inline-flex items-center gap-2 rounded-lg border border-line px-3 py-1.5 text-sm font-medium text-fg transition-colors hover:border-brand/50 hover:bg-surface-2"
          >
            <GitHubIcon className="size-4" />
            Star on GitHub
          </a>
        </div>
        {FOOTER_NAV.map((group) => (
          <nav key={group.title} aria-label={group.title}>
            <h2 className="text-sm font-semibold text-fg">{group.title}</h2>
            <ul className="mt-4 space-y-2.5">
              {group.links.map((link) => (
                <li key={link.href}>
                  {link.external ? (
                    <a
                      href={link.href}
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-sm text-muted transition-colors hover:text-fg"
                    >
                      {link.label}
                      <ArrowUpRight className="size-3.5 opacity-60" aria-hidden="true" />
                    </a>
                  ) : (
                    <SiteLink href={link.href} className="text-sm text-muted transition-colors hover:text-fg">
                      {link.label}
                    </SiteLink>
                  )}
                </li>
              ))}
            </ul>
          </nav>
        ))}
      </div>
      <div className="border-t border-line">
        <div className="container-page flex flex-col gap-3 py-6 text-[13px] text-muted sm:flex-row sm:items-center sm:justify-between">
          <p>
            © 2026 Chaos Kitten contributors ·{" "}
            <a href={LINKS.license} rel="noopener noreferrer" className="underline-offset-4 hover:text-fg hover:underline">
              MIT License
            </a>{" "}
            · A{" "}
            <a href={ORG_URL} rel="noopener noreferrer" className="underline-offset-4 hover:text-fg hover:underline">
              Last Neuron
            </a>{" "}
            project
          </p>
          <p className="flex items-center gap-3">
            <span>Only scan systems you are authorized to test.</span>
            <span className="font-mono text-subtle">v{VERSION}</span>
          </p>
        </div>
      </div>
    </footer>
  );
}
