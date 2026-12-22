import fs from "node:fs";
import path from "node:path";

import { ArrowRight, Check, LayoutDashboard } from "lucide-react";
import Image from "next/image";

import { COMMANDS, DASHBOARD_URL } from "@/lib/site";

import { BrowserFrame } from "../browser-frame";
import { ButtonLink } from "../button";
import { Command } from "../command";
import { Section } from "../section";

const FEATURES = [
  "Scan history from the CLI, the dashboard and coding agents in one place",
  "Start scans of a spec and MCP servers, with the same safety settings as the CLI",
  "Watch progress live and filter findings by severity, confidence, category and text",
  "Open the full evidence for any finding and download every report format",
  "Binds to 127.0.0.1, and its API needs a token printed in the start-up link",
];

// Optional screenshots, dark and light: dropped in by the release screenshot refresh (see README).
const hasScreenshot = ["dashboard.webp", "dashboard-light.webp"].every((name) =>
  fs.existsSync(path.join(process.cwd(), "public/screenshots", name)),
);
const SCREENSHOT_ALT =
  "The dashboard's scan view for the lab: phases, 38 endpoints, 1,732 requests, severity counters and the findings table, led by an OS command injection in the MCP tool run_diagnostics and SQL injection in POST /api/login.";

export function Dashboard() {
  return (
    <Section
      id="dashboard"
      eyebrow="Local dashboard"
      title="A web UI that never leaves your machine"
      lede={
        <>
          <code className="rounded-md bg-surface-2 px-1.5 py-0.5 font-mono text-[0.9em] text-fg">{COMMANDS.serve}</code> opens a
          dashboard at {DASHBOARD_URL}. No account, no cloud, nothing loaded from the internet: your scan data stays on
          disk.
        </>
      }
    >
      <div className="mt-14 grid grid-cols-1 items-center gap-12 lg:grid-cols-[minmax(0,0.85fr)_minmax(0,1.15fr)]">
        <div>
          <ul className="space-y-3.5">
            {FEATURES.map((item) => (
              <li key={item} className="flex gap-3 text-[15px] leading-6 text-fg">
                <Check className="mt-0.5 size-5 shrink-0 text-ok" aria-hidden="true" />
                {item}
              </li>
            ))}
          </ul>
          <div className="mt-8 flex flex-wrap items-center gap-3">
            <ButtonLink href="/demo/">
              Try the live demo <ArrowRight className="size-4" aria-hidden="true" />
            </ButtonLink>
            <span className="text-sm text-muted">Runs in your browser on sample data.</span>
          </div>
        </div>
        {hasScreenshot ? (
          <BrowserFrame url={DASHBOARD_URL}>
            <Image
              src="/screenshots/dashboard.webp"
              alt={SCREENSHOT_ALT}
              width={2880}
              height={1800}
              sizes="(min-width: 1024px) 640px, 100vw"
              className="hidden h-auto w-full dark:block"
            />
            <Image
              src="/screenshots/dashboard-light.webp"
              alt={SCREENSHOT_ALT}
              width={2880}
              height={1800}
              sizes="(min-width: 1024px) 640px, 100vw"
              className="h-auto w-full dark:hidden"
            />
          </BrowserFrame>
        ) : (
          <BrowserFrame url={DASHBOARD_URL}>
            <div className="grid min-h-[22rem] place-items-center p-8">
              <div className="w-full max-w-md text-center">
                <span className="mx-auto flex size-14 items-center justify-center rounded-2xl bg-tile-sky text-ink">
                  <LayoutDashboard className="size-7" aria-hidden="true" />
                </span>
                <p className="mt-5 text-lg font-semibold text-fg">Scans, findings and reports in one place</p>
                <p className="mt-2 text-sm leading-6 text-muted">Start it from any project directory:</p>
                <Command command={COMMANDS.serve} label="Copy serve command" className="mt-4 text-left" />
              </div>
            </div>
          </BrowserFrame>
        )}
      </div>
    </Section>
  );
}
