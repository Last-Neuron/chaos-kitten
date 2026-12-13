import { ArrowRight } from "lucide-react";
import type { Metadata } from "next";

import { ButtonLink } from "@/components/button";
import { LogoMark } from "@/components/logo";
import { SiteFooter } from "@/components/site-footer";
import { SiteHeader } from "@/components/site-header";

export const metadata: Metadata = {
  title: "Page not found",
  robots: { index: false, follow: true },
};

export default function NotFound() {
  return (
    <>
      <a href="#main" className="skip-link">
        Skip to content
      </a>
      <SiteHeader />
      <main id="main" tabIndex={-1} className="relative isolate overflow-hidden outline-none">
        <div className="hero-glow pointer-events-none absolute inset-0 -z-10" aria-hidden="true" />
        <div className="container-page flex min-h-[60vh] flex-col items-center justify-center py-24 text-center">
          <LogoMark size={88} />
          <p className="mt-8 font-mono text-sm text-brand-strong">404</p>
          <h1 className="mt-2 text-4xl font-semibold tracking-tight text-fg">The kitten knocked this page off the table</h1>
          <p className="mt-4 max-w-md text-lg text-muted">It doesn&apos;t exist, or it moved when the docs were reorganized for 1.0.</p>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <ButtonLink href="/">Back home</ButtonLink>
            <ButtonLink href="/docs/" variant="secondary">
              Browse the docs <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
          </div>
        </div>
      </main>
      <SiteFooter />
    </>
  );
}
