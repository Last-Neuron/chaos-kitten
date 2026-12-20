import Link from "next/link";

import { LINKS, PRIMARY_NAV, VERSION } from "@/lib/site";

import { ButtonLink } from "./button";
import { GitHubIcon } from "./icons";
import { Logo } from "./logo";
import { MobileMenu } from "./mobile-menu";
import { NavLinks } from "./nav-links";
import { ThemeToggle } from "./theme-toggle";

export function SiteHeader() {
  return (
    <header className="sticky top-0 z-50 border-b border-line/70 bg-bg/75 backdrop-blur-xl">
      <div className="container-page relative flex h-16 items-center gap-4">
        <Logo />
        <Link
          href="/changelog/"
          className="hidden rounded-full border border-line px-2 py-0.5 font-mono text-[11px] text-muted transition-colors hover:border-brand/50 hover:text-fg sm:inline-block"
          aria-label={`Version ${VERSION}: read the changelog`}
        >
          v{VERSION}
        </Link>
        <nav aria-label="Main" className="ml-4 hidden md:block">
          <NavLinks links={PRIMARY_NAV} />
        </nav>
        <div className="ml-auto flex items-center gap-1">
          <a
            href={LINKS.repo}
            rel="noopener noreferrer"
            className="hidden size-9 items-center justify-center rounded-lg text-muted transition-colors hover:bg-surface-2 hover:text-fg sm:inline-flex"
            aria-label="Chaos Kitten on GitHub"
            title="Chaos Kitten on GitHub"
          >
            <GitHubIcon className="size-[18px]" />
          </a>
          <ThemeToggle />
          <ButtonLink href="/docs/" size="sm" className="ml-2 hidden lg:inline-flex">
            Get started
          </ButtonLink>
          <MobileMenu links={PRIMARY_NAV} repoUrl={LINKS.repo} />
        </div>
      </div>
    </header>
  );
}
