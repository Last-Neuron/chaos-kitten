import { BookOpen, Bot, Bug, CheckCircle2, CircleSlash, FolderOpen, KeyRound, Moon, Package, Palette, Server, Sun } from "lucide-react";
import { useSyncExternalStore, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";

import { authSignal } from "../api/authSignal";
import { useServerInfo } from "../api/queries";
import { tokenStore } from "../api/token";
import { LogoMark, Wordmark } from "../components/layout/Logo";
import { PageHeader } from "../components/layout/PageHeader";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { CopyButton } from "../components/ui/CopyButton";
import { GithubIcon } from "../components/ui/GithubIcon";
import { RichText } from "../components/ui/RichText";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { Skeleton } from "../components/ui/Spinner";
import { useToast } from "../components/ui/toastContext";
import { useDocumentTitle } from "../hooks/useDocumentTitle";
import { useTheme } from "../hooks/useTheme";
import { DOCS_URL, IS_MOCK, ISSUES_URL, OWASP_API_TOP10_URL, REPO_URL, WEBSITE_URL } from "../lib/env";

function Row({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="grid gap-1 py-3 sm:grid-cols-[11rem_1fr] sm:gap-4">
      <dt className="text-body-2-regular text-subtle">{label}</dt>
      <dd className="min-w-0 text-body-regular">
        {children}
        {hint ? <div className="mt-1 text-body-2-regular text-subtle">{hint}</div> : null}
      </dd>
    </div>
  );
}

function YesNo({ ok, yes = "Available", no = "Not installed" }: { ok: boolean; yes?: string; no?: string }) {
  return ok ? (
    <span className="inline-flex items-center gap-1.5 text-body-regular text-ok">
      <CheckCircle2 className="size-4" aria-hidden /> {yes}
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-body-regular text-subtle">
      <CircleSlash className="size-4" aria-hidden /> {no}
    </span>
  );
}

const EXTRAS: { key: "pdf" | "mfa" | "browser"; label: string; install: string; what: string }[] = [
  { key: "pdf", label: "PDF reports", install: "pip install 'chaos-kitten[pdf]'", what: "Print-ready PDF export (WeasyPrint)." },
  { key: "mfa", label: "MFA / TOTP logins", install: "pip install 'chaos-kitten[mfa]'", what: "Login flows that need a one-time code." },
  { key: "browser", label: "Browser checks", install: "pip install 'chaos-kitten[browser]'", what: "Headless-browser verification (Playwright)." },
];

export function SettingsPage() {
  useDocumentTitle("Settings");
  const info = useServerInfo();
  const { theme, setTheme } = useTheme();
  const qc = useQueryClient();
  const { toast } = useToast();
  const hasToken = useSyncExternalStore(
    (cb) => tokenStore.subscribe(cb),
    () => tokenStore.get(),
  ) !== null;

  return (
    <>
      <PageHeader title="Settings & about" description="What this server can do, how it is secured, and where to learn more." />
      <div className="grid grid-cols-[minmax(0,1fr)] gap-6 xl:grid-cols-2">
        <Card aria-labelledby="server-title">
          <CardHeader id="server-title" icon={<Server className="size-4" aria-hidden />} title="Server" description={IS_MOCK ? "In-browser demo backend — nothing leaves this tab." : "chaos-kitten serve"} />
          <CardBody>
            {info.isPending ? (
              <div className="space-y-3" aria-busy>
                <Skeleton />
                <Skeleton />
                <Skeleton />
              </div>
            ) : info.isError ? (
              <QueryErrorState
                error={info.error}
                compact
                onRetry={() => {
                  void info.refetch();
                }}
              />
            ) : (
              <dl className="divide-y divide-line">
                <Row label="Version">
                  <span className="font-mono">v{info.data.version}</span>
                </Row>
                <Row label="Data directory" hint="Scans, events, audit logs and reports live here. Override with --data-dir or $CHAOS_KITTEN_HOME.">
                  <span className="inline-flex max-w-full items-center gap-1">
                    <FolderOpen className="size-4 shrink-0 text-subtle" aria-hidden />
                    <code className="truncate font-mono text-body-2-regular">{info.data.data_dir}</code>
                    <CopyButton text={info.data.data_dir} label="Copy data directory" />
                  </span>
                </Row>
                <Row label="API endpoint">
                  <code className="font-mono text-body-2-regular">{IS_MOCK ? "mock://chaos-kitten/api/v1" : `${window.location.origin}/api/v1`}</code>
                </Row>
                <Row label="Attack profiles">{info.data.profiles} loaded</Row>
              </dl>
            )}
          </CardBody>
        </Card>

        <Card aria-labelledby="auth-title">
          <CardHeader id="auth-title" icon={<KeyRound className="size-4" aria-hidden />} title="Access" description="chaos-kitten serve protects the API with a token by default" />
          <CardBody>
            <dl className="divide-y divide-line">
              <Row label="Server requires a token">
                {info.data ? <YesNo ok={info.data.auth_required} yes="Yes — every API call is authenticated" no="No (--no-token, loopback only)" /> : "—"}
              </Row>
              <Row label="Token in this tab" hint="Kept in sessionStorage (this tab only) and sent as Authorization: Bearer …">
                <div className="flex flex-wrap items-center gap-2">
                  {hasToken ? <Badge tone="success">Saved</Badge> : <Badge>None</Badge>}
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      authSignal.trigger();
                    }}
                  >
                    {hasToken ? "Replace token" : "Set token"}
                  </Button>
                  {hasToken ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        tokenStore.set(null);
                        void qc.invalidateQueries();
                        toast({ tone: "info", title: "Token removed from this tab" });
                      }}
                    >
                      Forget token
                    </Button>
                  ) : null}
                </div>
              </Row>
            </dl>
            <p className="mt-3 text-body-2-regular text-subtle">
              <code className="font-mono text-muted">chaos-kitten serve</code> prints a link ending in{" "}
              <code className="font-mono text-muted">#token=…</code>: the fragment never reaches the server or its logs, and the dashboard removes it
              from the address bar. <code className="font-mono text-muted">--no-token</code> is only accepted on a loopback address.
            </p>
          </CardBody>
        </Card>

        <Card aria-labelledby="llm-title">
          <CardHeader id="llm-title" icon={<Bot className="size-4" aria-hidden />} title="LLM assistant" description="Optional — scans are fully deterministic without it" />
          <CardBody>
            {info.data ? (
              <dl className="divide-y divide-line">
                <Row label="Status">
                  <YesNo ok={info.data.llm.available} yes="Enabled" no="Disabled" />
                </Row>
                {info.data.llm.available ? (
                  <>
                    <Row label="Provider">{info.data.llm.provider ?? "—"}</Row>
                    <Row label="Model">
                      <span className="font-mono">{info.data.llm.model ?? "default"}</span>
                    </Row>
                  </>
                ) : (
                  <Row label="Why">
                    <RichText text={info.data.llm.reason ?? "No provider configured."} className="text-muted" />
                  </Row>
                )}
                <Row label="What it adds" hint="It never raises a severity and never sends destructive payloads.">
                  Focus scans with a natural-language goal, suggest extra payloads, and triage findings.
                </Row>
              </dl>
            ) : (
              <Skeleton />
            )}
          </CardBody>
        </Card>

        <Card aria-labelledby="extras-title">
          <CardHeader id="extras-title" icon={<Package className="size-4" aria-hidden />} title="Optional extras" description="Install only what you need" />
          <ul className="divide-y divide-line border-t border-line">
            {EXTRAS.map((x) => (
              <li key={x.key} className="flex flex-wrap items-center gap-3 px-5 py-3">
                <div className="min-w-0 flex-1">
                  <p className="text-body-regular font-medium">{x.label}</p>
                  <p className="text-body-2-regular text-subtle">{x.what}</p>
                </div>
                {info.data?.extras[x.key] ? (
                  <YesNo ok />
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-lg bg-surface-2 px-2 py-1">
                    <code className="font-mono text-caption-1-regular text-muted">{x.install}</code>
                    <CopyButton text={x.install} label={`Copy install command for ${x.label}`} />
                  </span>
                )}
              </li>
            ))}
          </ul>
        </Card>

        <Card aria-labelledby="appearance-title">
          <CardHeader id="appearance-title" icon={<Palette className="size-4" aria-hidden />} title="Appearance" description="Saved in this browser" />
          <CardBody>
            <SegmentedControl
              label="Colour theme"
              value={theme}
              onChange={setTheme}
              options={[
                { value: "dark", label: "Dark", icon: <Moon className="size-4" aria-hidden /> },
                { value: "light", label: "Light", icon: <Sun className="size-4" aria-hidden /> },
              ]}
            />
            <p className="mt-3 text-body-2-regular text-subtle">Animations follow your system’s reduced-motion setting.</p>
          </CardBody>
        </Card>

        <Card aria-labelledby="about-title">
          <CardBody className="pt-5">
            <div className="flex items-center gap-4">
              <LogoMark size={56} />
              <div>
                <h2 id="about-title">
                  <Wordmark size="lg" />
                </h2>
                <p className="mt-1 text-body-2-regular text-muted">Open-source API security scanner · MIT licensed</p>
              </div>
            </div>
            <p className="mt-4 text-body-regular text-muted">
              Knocks every vase off your API’s shelf, safely: strict scope, nothing destructive by default, every request in the audit log.
            </p>
            <ul className="mt-4 grid gap-2 sm:grid-cols-2">
              {[
                { href: DOCS_URL, label: "Documentation", icon: <BookOpen className="size-4" aria-hidden /> },
                { href: REPO_URL, label: "GitHub repository", icon: <GithubIcon className="size-4" /> },
                { href: ISSUES_URL, label: "Report an issue", icon: <Bug className="size-4" aria-hidden /> },
                { href: OWASP_API_TOP10_URL, label: "OWASP API Top 10 (2023)", icon: <BookOpen className="size-4" aria-hidden /> },
                { href: WEBSITE_URL, label: "Website", icon: <LogoMark size={16} /> },
              ].map((l) => (
                <li key={l.href}>
                  <a
                    href={l.href}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-2 rounded-lg border border-line px-3 py-2 text-body-regular font-medium text-muted transition-colors hover:border-line-strong hover:text-fg"
                  >
                    {l.icon}
                    {l.label}
                  </a>
                </li>
              ))}
            </ul>
          </CardBody>
        </Card>
      </div>
    </>
  );
}
