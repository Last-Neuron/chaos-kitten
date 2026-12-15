import { BookOpen, LayoutDashboard, Menu, Plus, Radar, Settings, Shapes, X, type LucideIcon } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router";

import { ApiError } from "../../api/errors";
import { useScans, useServerInfo } from "../../api/queries";
import { cn } from "../../lib/cn";
import { DOCS_URL, IS_MOCK, REPO_URL } from "../../lib/env";
import { ButtonLink } from "../ui/Button";
import { useModal } from "../ui/focus";
import { GithubIcon } from "../ui/GithubIcon";
import { DemoBanner } from "./DemoBanner";
import { LogoMark, Wordmark } from "./Logo";
import { ThemeToggle } from "./ThemeToggle";
import { TokenDialog } from "./TokenDialog";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  end?: boolean;
}

const NAV: NavItem[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/scans", label: "Scans", icon: Radar },
  { to: "/profiles", label: "Attack profiles", icon: Shapes },
  { to: "/settings", label: "Settings", icon: Settings },
];

function useNavBadges(): Record<string, string | undefined> {
  const running = useScans({ status: "running", limit: 20 });
  const info = useServerInfo();
  const runningCount = running.data?.total ?? 0;
  return {
    "/scans": runningCount > 0 ? `${runningCount} live` : undefined,
    "/profiles": info.data ? String(info.data.profiles) : undefined,
  };
}

function NavLinks({ onNavigate }: { onNavigate?: () => void }) {
  const badges = useNavBadges();
  return (
    <ul className="space-y-0.5">
      {NAV.map((item) => {
        const badge = badges[item.to];
        const Icon = item.icon;
        return (
          <li key={item.to}>
            <NavLink
              to={item.to}
              end={item.end ?? false}
              onClick={onNavigate}
              className={({ isActive }) =>
                cn(
                  "group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                  isActive ? "bg-surface-2 text-fg" : "text-muted hover:bg-surface-2/60 hover:text-fg",
                )
              }
            >
              {({ isActive }) => (
                <>
                  {isActive ? <span aria-hidden className="absolute inset-y-1.5 left-0 w-[3px] rounded-r-full brand-gradient" /> : null}
                  <Icon className={cn("size-[18px]", isActive ? "text-brand-strong" : "text-subtle group-hover:text-muted")} aria-hidden />
                  <span className="flex-1">{item.label}</span>
                  {badge ? (
                    <span
                      className={cn(
                        "rounded-full px-1.5 py-px text-[11px] tabular-nums",
                        badge.endsWith("live") ? "bg-brand/20 text-brand-strong" : "bg-surface-3 text-subtle",
                      )}
                    >
                      {badge}
                    </span>
                  ) : null}
                </>
              )}
            </NavLink>
          </li>
        );
      })}
    </ul>
  );
}

function ServerStatus() {
  const info = useServerInfo();
  const ok = info.isSuccess;
  // A 401 means the server is up but this tab has no (valid) token.
  const locked = !ok && info.error instanceof ApiError && info.error.isUnauthorized;
  const label = info.isPending ? "Connecting…" : ok ? (IS_MOCK ? "Demo backend" : "Connected") : locked ? "Locked — token needed" : "Offline";
  return (
    <div className="rounded-xl border border-line bg-surface-2/50 px-3 py-2.5 text-xs">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-2 font-medium text-fg">
          <span
            aria-hidden
            className={cn(
              "size-2 rounded-full",
              info.isPending ? "bg-subtle" : ok ? "bg-ok shadow-[0_0_0_3px_rgb(52_211_153/0.18)]" : locked ? "bg-warn" : "bg-danger",
            )}
          />
          {label}
        </span>
        {info.data ? <span className="font-mono text-subtle">v{info.data.version}</span> : null}
      </div>
      {info.data ? (
        <p className="mt-1 text-subtle">
          {info.data.llm.available
            ? `LLM assistant: ${info.data.llm.provider ?? "on"}${info.data.llm.model ? ` · ${info.data.llm.model}` : ""}`
            : "Deterministic mode · no LLM"}
        </p>
      ) : null}
    </div>
  );
}

function SidebarFooterLinks() {
  return (
    <div className="flex items-center gap-1">
      <ThemeToggle />
      <a
        href={REPO_URL}
        target="_blank"
        rel="noreferrer"
        className="rounded-lg p-2 text-muted transition-colors hover:bg-surface-2 hover:text-fg"
        aria-label="Chaos Kitten on GitHub (opens in a new tab)"
        title="GitHub"
      >
        <GithubIcon className="size-[18px]" />
      </a>
      <a
        href={DOCS_URL}
        target="_blank"
        rel="noreferrer"
        className="rounded-lg p-2 text-muted transition-colors hover:bg-surface-2 hover:text-fg"
        aria-label="Documentation (opens in a new tab)"
        title="Docs"
      >
        <BookOpen className="size-[18px]" aria-hidden />
      </a>
    </div>
  );
}

function SidebarContents({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <>
      <div className="flex items-center gap-2.5 px-2">
        <LogoMark size={34} />
        <div className="min-w-0">
          <Wordmark />
          <div className="mt-1 text-[11.5px] text-subtle">API security scanner</div>
        </div>
      </div>
      <ButtonLink to="/scans/new" variant="primary" className="mt-6 w-full" icon={<Plus className="size-4" aria-hidden />} onClick={onNavigate}>
        New scan
      </ButtonLink>
      <nav aria-label="Main" className="mt-6">
        <NavLinks {...(onNavigate ? { onNavigate } : {})} />
      </nav>
      <div className="mt-auto space-y-3 pt-6">
        <ServerStatus />
        <SidebarFooterLinks />
      </div>
    </>
  );
}

function MobileNav({ open, onClose }: { open: boolean; onClose: () => void }) {
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open, onClose);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 lg:hidden">
      <div className="absolute inset-0 animate-fade-in bg-black/50" aria-hidden onClick={onClose} />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label="Navigation"
        tabIndex={-1}
        className="absolute inset-y-0 left-0 flex w-72 max-w-[85vw] flex-col border-r border-line bg-surface p-4 shadow-2xl outline-none"
      >
        <button
          type="button"
          onClick={onClose}
          className="absolute top-3 right-3 rounded-lg p-1.5 text-subtle hover:bg-surface-2 hover:text-fg"
          aria-label="Close navigation"
        >
          <X className="size-5" aria-hidden />
        </button>
        <SidebarContents onNavigate={onClose} />
      </div>
    </div>
  );
}

export function AppShell() {
  const [navOpen, setNavOpen] = useState(false);
  const location = useLocation();
  const mainRef = useRef<HTMLElement>(null);

  // Move focus to the page on navigation (screen readers announce the new page).
  const firstRender = useRef(true);
  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    mainRef.current?.focus({ preventScroll: true });
    window.scrollTo({ top: 0 });
  }, [location.pathname]);

  return (
    <div className="min-h-dvh lg:grid lg:grid-cols-[256px_minmax(0,1fr)]">
      <a
        href="#main"
        className="sr-only z-50 rounded-lg bg-surface px-3 py-2 text-sm font-medium focus:not-sr-only focus:fixed focus:top-3 focus:left-3"
      >
        Skip to content
      </a>
      <div className="hidden border-r border-line bg-surface/70 lg:block">
        <aside aria-label="Sidebar" className="sticky top-0 flex h-dvh flex-col px-4 py-5">
          <SidebarContents />
        </aside>
      </div>
      <div className="min-w-0">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-line bg-bg/85 px-4 py-2.5 backdrop-blur lg:hidden">
          <button
            type="button"
            onClick={() => {
              setNavOpen(true);
            }}
            className="rounded-lg p-2 text-muted hover:bg-surface-2 hover:text-fg"
            aria-label="Open navigation"
            aria-expanded={navOpen}
          >
            <Menu className="size-5" aria-hidden />
          </button>
          <NavLink to="/" className="flex items-center gap-2">
            <LogoMark size={26} />
            <Wordmark />
          </NavLink>
          <div className="ml-auto flex items-center gap-1">
            <ButtonLink to="/scans/new" variant="primary" size="sm" icon={<Plus className="size-4" aria-hidden />}>
              <span className="hidden sm:inline">New scan</span>
              <span className="sr-only sm:hidden">New scan</span>
            </ButtonLink>
            <ThemeToggle />
          </div>
        </header>
        {IS_MOCK ? <DemoBanner /> : null}
        <main ref={mainRef} id="main" tabIndex={-1} className="mx-auto max-w-7xl px-4 py-6 outline-none sm:px-6 lg:px-8 lg:py-8">
          <Outlet />
        </main>
      </div>
      <MobileNav
        open={navOpen}
        onClose={() => {
          setNavOpen(false);
        }}
      />
      <TokenDialog />
    </div>
  );
}
