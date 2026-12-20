import { ArrowUpRight, LayoutDashboard } from "lucide-react";
import type { Metadata } from "next";

import { ExternalButton } from "@/components/button";
import { Command } from "@/components/command";
import { PageHeader } from "@/components/page-header";
import { pageMetadata } from "@/lib/metadata";
import { COMMANDS, DASHBOARD_URL, LINKS, PRE_RELEASE_INSTALL } from "@/lib/site";

/*
 * Fallback for /demo/ — only registered when the dashboard's static demo build
 * was not copied to public/demo/ (see next.config.ts and scripts/copy-demo.mjs).
 */
export const metadata: Metadata = pageMetadata({
  title: "Live demo",
  description: "Run the Chaos Kitten dashboard locally with chaos-kitten serve.",
  path: "/demo/",
});

export default function DemoFallbackPage() {
  return (
    <>
      <PageHeader
        eyebrow="Live demo"
        title="The dashboard demo isn't part of this build"
        lede="The interactive demo is a static build of the real dashboard with sample data. It wasn't available when this site was built, but the dashboard itself is one command away."
      />
      <div className="container-page grid grid-cols-1 gap-6 py-14 lg:grid-cols-2">
        <div className="card p-7">
          <span className="flex size-11 items-center justify-center rounded-xl border border-brand-line bg-brand-soft text-brand-strong">
            <LayoutDashboard className="size-5" aria-hidden="true" />
          </span>
          <h2 className="mt-5 text-xl font-semibold text-fg">Run the dashboard locally</h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            It opens at {DASHBOARD_URL}, binds to localhost only, and keeps every scan on your disk.
          </p>
          <div className="mt-5 grid gap-2">
            <Command command={PRE_RELEASE_INSTALL ?? COMMANDS.install} label="Copy install command" />
            <Command command={COMMANDS.serve} label="Copy serve command" />
          </div>
        </div>
        <div className="card p-7">
          <h2 className="text-xl font-semibold text-fg">Explore it with sample data</h2>
          <p className="mt-2 text-sm leading-6 text-muted">
            From a clone of the repository, the dashboard has a mock mode that needs no scanner or backend:
          </p>
          <div className="mt-5 grid gap-2">
            <Command command="cd dashboard && npm ci" label="Copy install command" />
            <Command command="npm run dev:mock" label="Copy mock mode command" />
          </div>
          <ExternalButton href={`${LINKS.repo}/tree/main/dashboard`} variant="secondary" className="mt-6">
            Dashboard source <ArrowUpRight className="size-4" aria-hidden="true" />
          </ExternalButton>
        </div>
      </div>
    </>
  );
}
