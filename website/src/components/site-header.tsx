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
    <header className="sticky top-0 z-50 pt-3">
      <div className="container-page">
        <div className="relative flex h-16 items-center gap-3 rounded-full border border-(--rim) bg-surface px-3 shadow-[0_18px_40px_-28px_rgb(28_34_51/0.45)] backdrop-blur-xl">
          <Logo />
          <Link
            href="/changelog/"
            className="hidden rounded-full bg-surface-2 px-2 py-0.5 font-mono text-xs text-muted transition-colors hover:text-fg lg:inline-block"
            aria-label={`Version ${VERSION}: read the changelog`}
          >
            v{VERSION}
          </Link>
          <nav aria-label="Main" className="mx-auto hidden lg:block">
            <NavLinks links={PRIMARY_NAV} />
          </nav>
          <div className="ml-auto flex items-center gap-1 lg:ml-0">
            <a
              href={LINKS.repo}
              rel="noopener noreferrer"
              className="hidden size-10 items-center justify-center rounded-full text-muted transition-colors hover:bg-surface-2 hover:text-fg sm:inline-flex"
              aria-label="Chaos Kitten on GitHub"
              title="Chaos Kitten on GitHub"
            >
              <GitHubIcon className="size-[18px]" />
            </a>
            <ThemeToggle />
            <span className="ml-2 hidden lg:block">
              <ButtonLink href="/docs/" size="sm">
                Get started
              </ButtonLink>
            </span>
            <MobileMenu links={PRIMARY_NAV} repoUrl={LINKS.repo} />
          </div>
        </div>
      </div>
    </header>
  );
}
