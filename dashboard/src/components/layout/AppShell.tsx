import { BookOpen, LayoutDashboard, Plus, Radar, Settings, Shapes, type LucideIcon } from "lucide-react";
import { useEffect, useRef } from "react";
import { NavLink, Outlet, useLocation } from "react-router";

import { ApiError } from "../../api/errors";
import { useScans, useServerInfo } from "../../api/queries";
import { cn } from "../../lib/cn";
import { DOCS_URL, IS_MOCK, REPO_URL } from "../../lib/env";
import { ButtonLink } from "../ui/Button";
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

const OVERVIEW: NavItem = { to: "/", label: "Overview", icon: LayoutDashboard, end: true };
const SCANS: NavItem = { to: "/scans", label: "Scans", icon: Radar };
const PROFILES: NavItem = { to: "/profiles", label: "Attack profiles", icon: Shapes };
const SETTINGS: NavItem = { to: "/settings", label: "Settings", icon: Settings };
const NAV = [OVERVIEW, SCANS, PROFILES, SETTINGS];

const DOCK_ITEM =
  "relative grid size-11 place-items-center rounded-full text-white/75 transition-colors outline-none hover:bg-white/15 hover:text-white focus-visible:ring-2 focus-visible:ring-white";

/** Section tabs in the top bar, from the `lg` breakpoint up. */
function TopNav() {
  const running = useScans({ status: "running", limit: 20 });
  const live = running.data?.total ?? 0;
  return (
    <nav aria-label="Main" className="card hidden rounded-full p-1 lg:block">
      <ul className="flex gap-0.5">
        {NAV.map((item) => (
          <li key={item.to}>
            <NavLink
              to={item.to}
              end={item.end ?? false}
              className={({ isActive }) =>
                cn(
                  "flex h-10 items-center gap-2 rounded-full px-4 text-body-semibold whitespace-nowrap transition-colors",
                  isActive ? "bg-accent-600 text-accent-contrast" : "hover:bg-surface-2",
                )
              }
            >
              {item.label}
              {item === SCANS && live > 0 ? (
                <span className="rounded-full bg-tile-mint px-1.5 text-caption-1-semibold text-ink">{live} live</span>
              ) : null}
            </NavLink>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** The bottom bar on phones and tablets: every section, with New scan in the middle. */
function PhoneDock() {
  const item = (n: NavItem) => (
    <NavLink
      key={n.to}
      to={n.to}
      end={n.end ?? false}
      aria-label={n.label}
      className={({ isActive }) =>
        cn(DOCK_ITEM, isActive && "bg-white/15 text-white after:absolute after:bottom-1 after:size-1 after:rounded-full after:bg-tile-mint after:content-['']")
      }
    >
      <n.icon className="size-5" aria-hidden />
    </NavLink>
  );
  return (
    <nav
      aria-label="Main"
      className="fixed inset-x-0 bottom-[max(12px,env(safe-area-inset-bottom))] z-40 mx-auto flex w-max gap-1.5 rounded-full bg-dock p-1.5 shadow-[0_20px_40px_-18px_rgb(10_14_26/0.7)] lg:hidden"
    >
      {item(OVERVIEW)}
      {item(SCANS)}
      <NavLink to="/scans/new" aria-label="New scan" className={cn(DOCK_ITEM, "bg-white text-ink hover:bg-white/90 hover:text-ink")}>
        <Plus className="size-5" aria-hidden />
      </NavLink>
      {item(PROFILES)}
      {item(SETTINGS)}
    </nav>
  );
}

/** The tool dock at the left edge on wide screens: appearance, docs and the repository. */
function ToolDock() {
  return (
    <aside
      aria-label="Tools"
      className="fixed top-1/2 left-5 z-30 hidden -translate-y-1/2 flex-col gap-1 rounded-full bg-dock p-1.5 shadow-[0_20px_40px_-18px_rgb(10_14_26/0.6)] lg:flex"
    >
      <ThemeToggle className={DOCK_ITEM} />
      <a href={DOCS_URL} target="_blank" rel="noreferrer" className={DOCK_ITEM} aria-label="Documentation (opens in a new tab)" title="Docs">
        <BookOpen className="size-[18px]" aria-hidden />
      </a>
      <a
        href={REPO_URL}
        target="_blank"
        rel="noreferrer"
        className={DOCK_ITEM}
        aria-label="Chaos Kitten on GitHub (opens in a new tab)"
        title="GitHub"
      >
        <GithubIcon className="size-[18px]" />
      </a>
    </aside>
  );
}

function ServerStatus() {
  const info = useServerInfo();
  const ok = info.isSuccess;
  // A 401 means the server is up but this tab has no (valid) token.
  const locked = !ok && info.error instanceof ApiError && info.error.isUnauthorized;
  const label = info.isPending ? "Connecting…" : ok ? (IS_MOCK ? "Demo backend" : "Connected") : locked ? "Locked — token needed" : "Offline";
  const llm = info.data
    ? info.data.llm.available
      ? `LLM assistant: ${info.data.llm.provider ?? "on"}${info.data.llm.model ? ` · ${info.data.llm.model}` : ""}`
      : "Deterministic mode, no LLM"
    : undefined;
  return (
    <>
      {/* Narrower screens have no room for the details, only for trouble. */}
      {info.isPending || ok ? null : (
        <span className="inline-flex items-center gap-1.5 text-caption-1-medium text-fg xl:hidden">
          <span aria-hidden className={cn("size-2 rounded-full", locked ? "bg-warn" : "bg-danger")} />
          {locked ? "Locked" : "Offline"}
        </span>
      )}
      <div className="hidden text-right text-caption-1-medium leading-tight xl:block">
        <div className="flex items-center justify-end gap-1.5 text-fg">
          <span aria-hidden className={cn("size-2 rounded-full", info.isPending ? "bg-subtle" : ok ? "bg-ok" : locked ? "bg-warn" : "bg-danger")} />
          {label}
          {info.data ? <span className="text-subtle">v{info.data.version}</span> : null}
        </div>
        {llm ? <p className="mt-0.5 text-subtle">{llm}</p> : null}
      </div>
    </>
  );
}

export function AppShell() {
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
    <div className="mx-auto max-w-[1480px] lg:pl-[84px]">
      <a
        href="#main"
        className="sr-only z-50 rounded-full bg-accent-600 px-4 py-2.5 text-body-semibold text-accent-contrast focus:not-sr-only focus:fixed focus:top-3 focus:left-3"
      >
        Skip to content
      </a>
      <header className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-3 px-4 pt-4 pb-5 sm:px-6 lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] lg:px-7 lg:pt-5 lg:pb-7">
        <NavLink to="/" className="flex w-max items-center gap-2.5 rounded-2xl" aria-label="Chaos Kitten, overview">
          <span className="card grid size-11 place-items-center rounded-[14px]">
            <LogoMark size={36} />
          </span>
          <span>
            <Wordmark className="block" />
            <span className="mt-1 block text-caption-1-medium text-subtle max-xl:hidden">API security scanner</span>
          </span>
        </NavLink>
        <TopNav />
        <div className="flex items-center gap-3 justify-self-end">
          <ServerStatus />
          <ThemeToggle className="lg:hidden" />
          <ButtonLink to="/scans/new" variant="primary" className="max-sm:hidden" icon={<Plus className="size-4" aria-hidden />}>
            New scan
          </ButtonLink>
        </div>
      </header>
      <main ref={mainRef} id="main" tabIndex={-1} className="px-4 pb-28 outline-none sm:px-6 lg:px-7 lg:pb-12">
        {IS_MOCK ? <DemoBanner /> : null}
        <Outlet />
      </main>
      <ToolDock />
      <PhoneDock />
      <TokenDialog />
    </div>
  );
}
