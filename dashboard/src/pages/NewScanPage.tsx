import {
  Bomb,
  Bot,
  CircleCheck,
  CircleX,
  ClipboardPaste,
  Eye,
  FileUp,
  FlaskConical,
  Gauge,
  KeyRound,
  Link2,
  Rocket,
  Search,
  Shield,
  ShieldAlert,
  Shapes,
  Target,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import { useId, useState, type DragEvent, type ReactNode, type SubmitEvent } from "react";
import { useNavigate } from "react-router";

import { errorMessage, fieldErrors } from "../api/errors";
import type { SpecPreview } from "../api/types";
import { useConfigDefaults, useCreateScan, usePreviewSpec, useProfiles, useServerInfo } from "../api/queries";
import { PageHeader } from "../components/layout/PageHeader";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { IdentityFields } from "../components/scans/IdentityFields";
import { McpEndpointsField } from "../components/scans/McpEndpointsField";
import { ProfilePicker } from "../components/scans/ProfilePicker";
import { SpecPreviewPanel } from "../components/scans/SpecPreviewPanel";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Field } from "../components/ui/Field";
import { RadioCards } from "../components/ui/RadioCards";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { Skeleton } from "../components/ui/Spinner";
import { Switch } from "../components/ui/Switch";
import { useToast } from "../components/ui/toastContext";
import { Tooltip } from "../components/ui/Tooltip";
import { useDocumentTitle } from "../hooks/useDocumentTitle";
import { cn } from "../lib/cn";
import { formatBytes, formatNumber, hostOf } from "../lib/format";
import {
  buildPreviewRequest,
  buildScanRequest,
  formFieldFor,
  mcpEndpointList,
  destructivePhrase,
  initialScanForm,
  MAX_SPEC_BYTES,
  validateScanForm,
  type ScanFormErrors,
  type ScanFormState,
  type SpecMode,
} from "../lib/scanForm";

/** The bundled lab (`chaos-kitten demo` / `examples/demo_api`) binds 127.0.0.1:5000. */
const DEMO_TARGET = "http://127.0.0.1:5000";

/** Paths the engine probes when no spec is given (mirrors `WELL_KNOWN_SPEC_PATHS`). */
const WELL_KNOWN_SPEC_HINT = "/openapi.json, /openapi.yaml, /swagger.json, /v3/api-docs";

/** Which section each validation key lives in (for the error summary). */
const SECTION_OF: Record<string, string> = {
  target: "sec-target",
  name: "sec-target",
  specUrl: "sec-spec",
  specContent: "sec-spec",
  profiles: "sec-profiles",
  maxRequests: "sec-safety",
  allowedDomains: "sec-safety",
  destructiveConfirm: "sec-safety",
  goal: "sec-advanced",
};

function sectionFor(key: string): string {
  if (key.startsWith("auth")) return "sec-auth";
  if (key.startsWith("mcpEndpoints")) return "sec-spec";
  return SECTION_OF[key] ?? "sec-target";
}

function Section({
  id,
  icon: Icon,
  title,
  description,
  actions,
  children,
  step,
}: {
  id: string;
  icon: LucideIcon;
  title: ReactNode;
  description: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  step: number;
}) {
  return (
    <Card id={id} aria-labelledby={`${id}-title`} className="scroll-mt-20">
      <CardHeader
        id={`${id}-title`}
        icon={
          <span className="relative grid size-8 place-items-center rounded-lg bg-brand/12 ring-1 ring-brand/25">
            <Icon className="size-4" aria-hidden />
            <span className="absolute -top-1.5 -right-1.5 grid size-4 place-items-center rounded-full bg-surface-3 text-[10px] font-semibold text-muted ring-1 ring-line-strong">
              {step}
            </span>
          </span>
        }
        title={title}
        description={description}
        actions={actions}
      />
      <CardBody className="space-y-5">{children}</CardBody>
    </Card>
  );
}

function SpecFileDrop({ form, onLoaded, error }: { form: ScanFormState; onLoaded: (content: string, name: string) => void; error?: string | undefined }) {
  const inputId = useId();
  const [dragging, setDragging] = useState(false);
  const [readError, setReadError] = useState<string | null>(null);
  const read = (file: File | undefined) => {
    setReadError(null);
    if (!file) return;
    if (file.size > MAX_SPEC_BYTES) {
      setReadError(`${file.name} is ${formatBytes(file.size)} — specs larger than 10 MiB are not accepted.`);
      return;
    }
    file
      .text()
      .then((text) => {
        onLoaded(text, file.name);
      })
      .catch(() => {
        setReadError(`Could not read ${file.name}.`);
      });
  };
  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    read(e.dataTransfer.files[0]);
  };
  const message = readError ?? error;
  return (
    <div>
      <label
        htmlFor={inputId}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => {
          setDragging(false);
        }}
        onDrop={onDrop}
        className={cn(
          "flex cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-ring",
          dragging ? "border-brand bg-brand/10" : message ? "border-danger/60" : "border-line-strong hover:border-subtle hover:bg-surface-2/50",
        )}
      >
        <FileUp className="size-7 text-brand-strong" aria-hidden />
        {form.specFileName ? (
          <span className="text-sm">
            <span className="font-medium text-fg">{form.specFileName}</span>{" "}
            <span className="text-muted">· {formatBytes(new Blob([form.specContent]).size)} loaded — drop another file to replace it</span>
          </span>
        ) : (
          <span className="text-sm text-muted">
            <span className="font-medium text-brand-strong">Choose a file</span> or drop it here
          </span>
        )}
        <span className="text-xs text-subtle">OpenAPI 2/3 (JSON or YAML), Postman 2.1 collection, or GraphQL SDL · up to 10 MiB</span>
        <input
          id={inputId}
          type="file"
          accept=".json,.yaml,.yml,.graphql,.gql,.txt,application/json,application/yaml,text/yaml"
          className="sr-only"
          aria-invalid={message ? true : undefined}
          onChange={(e) => {
            read(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
      </label>
      {message ? <p className="mt-1.5 text-[12.5px] font-medium text-danger">{message}</p> : null}
    </div>
  );
}

function ChecklistItem({ ok, warn = false, label, value }: { ok: boolean; warn?: boolean; label: string; value: ReactNode }) {
  const Icon = ok ? (warn ? TriangleAlert : CircleCheck) : CircleX;
  return (
    <li className="flex items-start gap-2.5 py-2">
      <Icon className={cn("mt-0.5 size-4 shrink-0", ok ? (warn ? "text-warn" : "text-ok") : "text-subtle")} aria-hidden />
      <div className="min-w-0 flex-1">
        <p className="text-xs text-subtle">{label}</p>
        <div className="truncate text-[13px] font-medium">{value}</div>
      </div>
    </li>
  );
}

/** The checklist line for the spec section. */
function specSummary(form: ScanFormState, preview: SpecPreview | null, previewFailed: boolean): string {
  const restCount = preview ? preview.endpoints.filter((e) => !e.mcp).length : 0;
  const count = preview ? ` · ${String(restCount)} endpoint${restCount === 1 ? "" : "s"}` : "";
  switch (form.specMode) {
    case "auto":
      if (mcpEndpointList(form).length) return "None (only the MCP servers are scanned)";
      if (preview) return `Found ${preview.source ? pathOf(preview.source) : "a spec"}${count}`;
      return previewFailed ? "Auto-discover (nothing found yet)" : "Auto-discover on the target";
    case "url":
      return form.specUrl.trim() ? form.specUrl.trim() + count : "Not set";
    case "upload":
    case "paste":
      return form.specContent ? (form.specFileName || "Pasted spec") + count : "Not set";
  }
}

/** The checklist line for the MCP servers. */
function mcpSummary(form: ScanFormState, preview: SpecPreview | null): string {
  const list = mcpEndpointList(form);
  const tools = preview ? preview.endpoints.filter((e) => e.mcp?.kind === "tool").length : 0;
  return list.join(", ") + (preview && tools ? ` · ${String(tools)} tool${tools === 1 ? "" : "s"}` : "");
}

function pathOf(url: string): string {
  try {
    return new URL(url).pathname;
  } catch {
    return url;
  }
}

export function NewScanPage() {
  useDocumentTitle("New scan");
  const navigate = useNavigate();
  const { toast } = useToast();
  const profiles = useProfiles();
  const defaults = useConfigDefaults();
  const info = useServerInfo();
  const create = useCreateScan();
  const preview = usePreviewSpec();

  const [form, setForm] = useState<ScanFormState>(() => initialScanForm());
  const [seeded, setSeeded] = useState(false);
  const [submitted, setSubmitted] = useState(false);
  const [serverErrors, setServerErrors] = useState<ScanFormErrors>({});
  const [generalError, setGeneralError] = useState<string | null>(null);

  // Seed profile selection + limits from the server once they arrive.
  if (!seeded && profiles.data && !defaults.isPending) {
    setSeeded(true);
    const defaultIds = profiles.data.filter((p) => p.default_enabled).map((p) => p.id);
    setForm((f) => ({
      ...f,
      profiles: f.profiles.length ? f.profiles : defaultIds,
      maxRequests: defaults.data ? (defaults.data.safety.max_requests === null ? "" : String(defaults.data.safety.max_requests)) : f.maxRequests,
      intensity: defaults.data?.scan.intensity ?? f.intensity,
    }));
  }

  const llm = info.data?.llm;
  const llmAvailable = llm?.available ?? false;
  const clientErrors = validateScanForm(form);
  const errors: ScanFormErrors = submitted ? { ...serverErrors, ...clientErrors } : serverErrors;
  const errorCount = Object.keys(errors).length;

  const update = (patch: Partial<ScanFormState>) => {
    setForm((f) => ({ ...f, ...patch }));
    // A server error is stale once the user edits that field.
    const keys = Object.keys(patch);
    if (keys.some((k) => k in serverErrors)) {
      setServerErrors((e) => Object.fromEntries(Object.entries(e).filter(([k]) => !keys.includes(k))));
    }
  };
  const updateSpec = (patch: Partial<ScanFormState>) => {
    update(patch);
    preview.reset();
  };

  const previewRequest = buildPreviewRequest(form);
  const runPreview = () => {
    if (previewRequest) preview.mutate(previewRequest);
  };
  // Invalid MCP endpoints would only earn a 422: fix them first.
  const mcpInvalid = Object.keys(clientErrors).some((k) => k.startsWith("mcpEndpoints"));
  const canPreview = previewRequest !== null && !mcpInvalid;
  const mcpCount = mcpEndpointList(form).length;
  const mcpOnly = form.specMode === "auto" && mcpCount > 0;

  const focusSection = (key: string) => {
    const section = document.getElementById(sectionFor(key));
    section?.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    const invalid = section?.querySelector<HTMLElement>('[aria-invalid="true"]');
    (invalid ?? section)?.focus({ preventScroll: true });
  };

  const submit = (e: SubmitEvent) => {
    e.preventDefault();
    setSubmitted(true);
    setGeneralError(null);
    const problems = validateScanForm(form);
    const first = Object.keys(problems)[0];
    if (first) {
      setTimeout(() => {
        focusSection(first);
      }, 0);
      return;
    }
    create.mutate(buildScanRequest(form, { llmAvailable }), {
      onSuccess: (summary) => {
        toast({ tone: "success", title: "Scan launched 🐾", description: `${hostOf(summary.target)} — watch it live.` });
        void navigate(`/scans/${encodeURIComponent(summary.id)}`);
      },
      onError: (error) => {
        const byField = fieldErrors(error);
        const mapped: ScanFormErrors = {};
        const unmapped: string[] = [];
        for (const [path, msg] of Object.entries(byField)) {
          const key = formFieldFor(path);
          if (key) mapped[key] = msg;
          else unmapped.push(`${path}: ${msg}`);
        }
        setServerErrors(mapped);
        const message = unmapped.length ? unmapped.join(" · ") : Object.keys(mapped).length ? null : errorMessage(error);
        setGeneralError(message);
        toast({ tone: "error", title: "The server rejected this scan", description: message ?? "Check the highlighted fields." });
      },
    });
  };

  const fillDemo = () => {
    updateSpec({ target: DEMO_TARGET, specMode: "auto", name: form.name || "Demo lab" });
  };

  const safetyLabel = form.dryRun ? "Dry run — nothing is sent" : form.destructive ? "Destructive mode ON" : "Safe (non-destructive)";

  return (
    <>
      <PageHeader
        title="New scan"
        description="Point the kitten at an API, pick its toys, and set the house rules. Safe by default: nothing destructive is sent unless you say so."
      />
      <form onSubmit={submit} noValidate className="grid gap-6 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="space-y-6">
          <Section
            id="sec-target"
            step={1}
            icon={Target}
            title="Target"
            description="The base URL every request is sent to. Only this host (plus the domains you allow below) is ever contacted."
            actions={
              <Button size="sm" variant="outline" icon={<FlaskConical className="size-4" aria-hidden />} onClick={fillDemo}>
                Use the demo lab
              </Button>
            }
          >
            <div className="grid gap-4 md:grid-cols-[3fr_2fr]">
              <Field label="Target URL" required error={errors.target} hint="e.g. http://127.0.0.1:5000 or https://staging.example.com/api">
                {(p) => (
                  <input
                    {...p}
                    type="url"
                    inputMode="url"
                    autoComplete="url"
                    spellCheck={false}
                    className="field-input font-mono"
                    value={form.target}
                    onChange={(e) => {
                      update({ target: e.target.value });
                    }}
                    placeholder="http://127.0.0.1:5000"
                  />
                )}
              </Field>
              <Field label="Scan name" error={errors.name} hint="Optional — shown in the scan list.">
                {(p) => (
                  <input
                    {...p}
                    className="field-input"
                    value={form.name}
                    maxLength={120}
                    onChange={(e) => {
                      update({ name: e.target.value });
                    }}
                    placeholder="Staging API — nightly"
                  />
                )}
              </Field>
            </div>
          </Section>

          <Section
            id="sec-spec"
            step={2}
            icon={FileUp}
            title={
              <span className="inline-flex items-center gap-2">
                API specification <Badge tone="neutral">Optional</Badge>
              </span>
            }
            description={
              <>
                OpenAPI 2/3.x, Postman 2.1 or GraphQL SDL: the spec tells the kitten every endpoint and parameter to play with. Without one, the
                kitten looks for a spec on the target at well-known URLs ({WELL_KNOWN_SPEC_HINT}, …). MCP servers for AI agents are added below.
              </>
            }
          >
            <SegmentedControl<SpecMode>
              label="How to provide the spec"
              value={form.specMode}
              onChange={(specMode) => {
                updateSpec({ specMode });
              }}
              options={[
                { value: "auto", label: "Auto-discover", icon: <Search className="size-4" aria-hidden /> },
                { value: "url", label: "From URL", icon: <Link2 className="size-4" aria-hidden /> },
                { value: "upload", label: "Upload file", icon: <FileUp className="size-4" aria-hidden /> },
                { value: "paste", label: "Paste", icon: <ClipboardPaste className="size-4" aria-hidden /> },
              ]}
            />
            {form.specMode === "auto" && !mcpOnly ? (
              <p className="rounded-xl border border-line bg-surface-2/50 px-4 py-3 text-[13px] text-muted">
                No spec needed. When the scan starts, the kitten tries <span className="font-mono text-fg">{WELL_KNOWN_SPEC_HINT}</span> and a few
                more paths on the target (then on its origin) and uses the first spec it can read.{" "}
                {form.target.trim() ? "Preview to check that one is found." : "Enter the target URL first to preview what it finds."}
              </p>
            ) : null}
            {form.specMode === "url" ? (
              <Field label="Spec URL" required error={errors.specUrl} hint="Fetched by the server, inside the scan scope.">
                {(p) => (
                  <input
                    {...p}
                    type="url"
                    inputMode="url"
                    spellCheck={false}
                    className="field-input font-mono"
                    value={form.specUrl}
                    onChange={(e) => {
                      updateSpec({ specUrl: e.target.value });
                    }}
                    placeholder="http://127.0.0.1:5000/openapi.yaml"
                  />
                )}
              </Field>
            ) : null}
            {form.specMode === "upload" ? (
              <SpecFileDrop
                form={form}
                error={errors.specContent}
                onLoaded={(specContent, specFileName) => {
                  updateSpec({ specContent, specFileName });
                }}
              />
            ) : null}
            {form.specMode === "paste" ? (
              <Field label="Spec content" required error={errors.specContent}>
                {(p) => (
                  <textarea
                    {...p}
                    rows={10}
                    spellCheck={false}
                    className="field-input resize-y font-mono text-[12.5px] leading-relaxed"
                    value={form.specContent}
                    onChange={(e) => {
                      updateSpec({ specContent: e.target.value, specFileName: "" });
                    }}
                    placeholder={"openapi: 3.0.3\ninfo:\n  title: My API\n  version: 1.0.0\npaths:\n  /users/{id}:\n    get: …"}
                  />
                )}
              </Field>
            ) : null}
            <McpEndpointsField
              values={form.mcpEndpoints}
              onChange={(mcpEndpoints) => {
                updateSpec({ mcpEndpoints });
              }}
              errors={errors}
              autoSpec={form.specMode === "auto"}
            />
            <div className="flex flex-wrap items-center gap-3">
              <Button
                variant="outline"
                icon={<Eye className="size-4" aria-hidden />}
                onClick={runPreview}
                loading={preview.isPending}
                disabled={!canPreview}
              >
                Preview endpoints
              </Button>
              <span className="text-[13px] text-subtle">
                {mcpOnly
                  ? "List the MCP servers' tools now, as the scan will."
                  : form.specMode === "auto"
                    ? `Look for a spec on the target now, as the scan will${mcpCount ? ", and list the MCP tools" : ""}.`
                    : `Check what the kitten will see before launching${mcpCount ? ", MCP tools included" : ""}.`}
              </span>
            </div>
            {preview.isError ? (
              <div role="alert" className="flex items-start gap-2 rounded-xl border border-danger/30 bg-danger/8 px-4 py-3 text-sm">
                <CircleX className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
                <div>
                  <p className="font-medium">
                    {mcpOnly ? "The MCP servers could not be listed" : form.specMode === "auto" ? "No spec found on the target" : "The spec could not be read"}
                  </p>
                  <p className="mt-0.5 text-[13px] text-muted">{errorMessage(preview.error)}</p>
                </div>
              </div>
            ) : null}
            {preview.data ? <SpecPreviewPanel preview={preview.data} /> : null}
          </Section>

          <Section
            id="sec-profiles"
            step={3}
            icon={Shapes}
            title="Attack profiles"
            description="Each profile is a toy: payloads plus a detection oracle. Defaults cover the OWASP API Top 10 without being noisy."
          >
            {profiles.isPending ? (
              <div className="space-y-2" aria-busy>
                <Skeleton className="h-9 w-72" />
                <Skeleton className="h-64" />
              </div>
            ) : profiles.isError ? (
              <QueryErrorState
                error={profiles.error}
                compact
                onRetry={() => {
                  void profiles.refetch();
                }}
              />
            ) : (
              <ProfilePicker
                profiles={profiles.data}
                selected={form.profiles}
                onChange={(ids) => {
                  update({ profiles: ids });
                }}
                error={errors.profiles}
              />
            )}
          </Section>

          <Section id="sec-intensity" step={4} icon={Gauge} title="Intensity" description="How hard the kitten plays: payloads per injection point and which slow checks run.">
            <RadioCards
              label="Intensity"
              value={form.intensity}
              onChange={(intensity) => {
                update({ intensity });
              }}
              options={[
                { value: "low", label: "Low", description: "A quick sniff — 3 payloads per injection point. Great for CI on every PR." },
                { value: "medium", label: "Medium", description: "Balanced default — 10 payloads per point, all fast checks." },
                { value: "high", label: "High", description: "Every toy in the box, plus time-based and rate-limit checks. Slow and loud." },
              ]}
            />
          </Section>

          <Section
            id="sec-safety"
            step={5}
            icon={Shield}
            title="Safety"
            description="House rules. Every request is checked against scope and safety policy and written to the audit log."
          >
            <div className={cn("rounded-xl border p-4 transition-colors", form.destructive ? "border-danger/50 bg-danger/6" : "border-line")}>
              <Switch
                checked={form.destructive}
                tone="danger"
                onChange={(destructive) => {
                  update({ destructive, destructiveConfirm: "" });
                }}
                label={
                  <span className="inline-flex items-center gap-2">
                    <Bomb className={cn("size-4", form.destructive ? "text-danger" : "text-subtle")} aria-hidden />
                    Destructive mode
                  </span>
                }
                description="Allow DELETE requests and payloads that may modify or destroy data."
              />
              {form.destructive ? (
                <div className="mt-4 space-y-3">
                  <div role="alert" className="flex items-start gap-2.5 rounded-lg border border-danger/40 bg-danger/10 px-3.5 py-3 text-[13px]">
                    <ShieldAlert className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
                    <p>
                      <span className="font-semibold text-danger">This can delete real data.</span>{" "}
                      <span className="text-fg/90">
                        Only use destructive mode against disposable environments you own — never production. Records, users and files
                        may be modified or removed.
                      </span>
                    </p>
                  </div>
                  <Field
                    label={
                      <>
                        Type <code className="rounded bg-surface-3 px-1 font-mono text-danger">{destructivePhrase(form.target)}</code> to confirm
                      </>
                    }
                    error={errors.destructiveConfirm}
                  >
                    {(p) => (
                      <input
                        {...p}
                        autoComplete="off"
                        spellCheck={false}
                        className="field-input font-mono"
                        value={form.destructiveConfirm}
                        onChange={(e) => {
                          update({ destructiveConfirm: e.target.value });
                        }}
                      />
                    )}
                  </Field>
                </div>
              ) : null}
            </div>
            <div className="grid gap-5 md:grid-cols-2">
              <Switch
                checked={form.dryRun}
                onChange={(dryRun) => {
                  update({ dryRun });
                }}
                label="Dry run"
                description="Plan and audit every request without sending any."
              />
              <Switch
                checked={form.passiveChecks}
                onChange={(passiveChecks) => {
                  update({ passiveChecks });
                }}
                label="Passive checks"
                description="Inspect every response for headers, secrets, verbose errors and cookies."
              />
            </div>
            <div className="grid gap-4 md:grid-cols-2">
              <Field label="Max requests" error={errors.maxRequests} hint="Hard budget for the whole scan. Leave empty for no limit.">
                {(p) => (
                  <input
                    {...p}
                    inputMode="numeric"
                    className="field-input tabular-nums"
                    value={form.maxRequests}
                    onChange={(e) => {
                      update({ maxRequests: e.target.value.replace(/[^\d]/g, "") });
                    }}
                    placeholder="10000"
                  />
                )}
              </Field>
              <Field label="Extra allowed domains" error={errors.allowedDomains} hint="Comma-separated. The target host is always allowed; *.example.com matches subdomains.">
                {(p) => (
                  <input
                    {...p}
                    spellCheck={false}
                    className="field-input font-mono"
                    value={form.allowedDomains}
                    onChange={(e) => {
                      update({ allowedDomains: e.target.value });
                    }}
                    placeholder="auth.example.com, *.cdn.example.com"
                  />
                )}
              </Field>
            </div>
          </Section>

          <Section
            id="sec-auth"
            step={6}
            icon={KeyRound}
            title="Authentication"
            description="Credentials are redacted in reports, events and the audit log. A second identity unlocks cross-user (BOLA) checks."
          >
            <IdentityFields
              identity={form.auth}
              onChange={(auth) => {
                update({ auth });
              }}
              errors={errors}
              prefix="auth"
              label="Default identity"
            />
            <div className="border-t border-line pt-5">
              <Switch
                checked={form.secondIdentity}
                onChange={(secondIdentity) => {
                  update({ secondIdentity });
                }}
                label="Add a second identity (user_b)"
                description="The kitten fetches objects owned by the default user while logged in as user_b to prove broken object-level authorization."
              />
              {form.secondIdentity ? (
                <div className="mt-4 rounded-xl border border-line p-4">
                  <IdentityFields
                    identity={form.authB}
                    onChange={(authB) => {
                      update({ authB });
                    }}
                    errors={errors}
                    prefix="authB"
                    label="Second identity"
                    allowNone={false}
                  />
                </div>
              ) : null}
            </div>
          </Section>

          <Section id="sec-advanced" step={7} icon={FlaskConical} title="Advanced" description="Extra phases that dig deeper. They add time and requests.">
            <div className="grid gap-5 md:grid-cols-3">
              <Switch
                checked={form.fuzz}
                onChange={(fuzz) => {
                  update({ fuzz });
                }}
                label="Fuzzing"
                description="Schema-aware negative inputs: wrong types, huge values, unicode."
              />
              <Switch
                checked={form.stateful}
                onChange={(stateful) => {
                  update({ stateful });
                }}
                label="Stateful flows"
                description="Create → read → update chains to find logic flaws."
              />
              <Switch
                checked={form.race}
                onChange={(race) => {
                  update({ race });
                }}
                label="Race conditions"
                description="Synchronised bursts against state-changing endpoints."
              />
            </div>
            <Tooltip
              block
              content={llmAvailable ? "Steers planning; never raises severities." : `LLM assistant unavailable — ${llm?.reason ?? "no provider configured"}`}
            >
              {(tip) => (
                <div className="w-full">
                  <Field
                    label={
                      <span className="inline-flex items-center gap-2">
                        <Bot className="size-4 text-brand-strong" aria-hidden /> Goal for the LLM assistant
                        {!llmAvailable ? <Badge>unavailable</Badge> : null}
                      </span>
                    }
                    error={errors.goal}
                    hint={llmAvailable ? "Optional, e.g. “focus on account takeover and payment endpoints”." : "Install chaos-kitten[ai] and set an API key (or run Ollama) to enable."}
                  >
                    {(p) => (
                      <textarea
                        {...p}
                        aria-describedby={[p["aria-describedby"], tip["aria-describedby"]].filter(Boolean).join(" ")}
                        rows={2}
                        disabled={!llmAvailable}
                        className="field-input resize-y"
                        value={form.goal}
                        onChange={(e) => {
                          update({ goal: e.target.value });
                        }}
                        placeholder="Focus on authentication and admin endpoints"
                      />
                    )}
                  </Field>
                </div>
              )}
            </Tooltip>
          </Section>
        </div>

        <aside className="xl:sticky xl:top-6 xl:self-start">
          <Card aria-labelledby="launch-title">
            <CardHeader id="launch-title" icon={<Rocket className="size-4" aria-hidden />} title="Ready to pounce?" description="Review, then launch." />
            <CardBody>
              <ul className="divide-y divide-line">
                <ChecklistItem ok={!clientErrors.target} label="Target" value={form.target.trim() ? <span className="font-mono">{form.target.trim()}</span> : "Not set"} />
                <ChecklistItem
                  ok={!clientErrors.specUrl && !clientErrors.specContent}
                  warn={form.specMode === "auto" && preview.isError}
                  label="Spec"
                  value={specSummary(form, preview.data ?? null, preview.isError)}
                />
                {mcpCount ? (
                  <ChecklistItem
                    ok={!mcpInvalid && !clientErrors.mcpEndpoints}
                    label="MCP servers"
                    value={<span className="font-mono">{mcpSummary(form, preview.data ?? null)}</span>}
                  />
                ) : null}
                <ChecklistItem ok={form.profiles.length > 0} label="Profiles" value={`${form.profiles.length} selected · ${form.intensity} intensity`} />
                <ChecklistItem ok warn={form.destructive} label="Safety" value={<span className={cn(form.destructive && "text-danger")}>{safetyLabel}</span>} />
                <ChecklistItem
                  ok
                  label="Auth"
                  value={
                    form.auth.kind === "none" ? "Unauthenticated" : `${form.auth.kind.replace("_", " ")}${form.secondIdentity ? " + user_b" : ""}`
                  }
                />
                <ChecklistItem
                  ok
                  label="Budget"
                  value={form.maxRequests ? `${formatNumber(Number(form.maxRequests))} requests max` : "No request limit"}
                />
              </ul>
              {submitted && errorCount > 0 ? (
                <div role="alert" className="mt-4 rounded-xl border border-danger/30 bg-danger/8 px-3.5 py-3">
                  <p className="text-[13px] font-semibold text-danger">
                    Fix {errorCount} problem{errorCount === 1 ? "" : "s"} first
                  </p>
                  <ul className="mt-1.5 space-y-1 text-[12.5px]">
                    {Object.entries(errors).map(([key, msg]) => (
                      <li key={key}>
                        <button
                          type="button"
                          onClick={() => {
                            focusSection(key);
                          }}
                          className="text-left text-muted underline-offset-2 hover:text-fg hover:underline"
                        >
                          {msg}
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {generalError ? (
                <p role="alert" className="mt-4 rounded-xl border border-danger/30 bg-danger/8 px-3.5 py-3 text-[12.5px] text-muted">
                  {generalError}
                </p>
              ) : null}
              <Button
                type="submit"
                variant={form.destructive ? "danger" : "primary"}
                size="lg"
                className="mt-5 w-full"
                loading={create.isPending}
                icon={<Rocket className="size-4" aria-hidden />}
              >
                {form.dryRun ? "Start dry run" : "Launch scan"}
              </Button>
              <p className="mt-3 text-center text-xs text-subtle">Only scan APIs you own or are authorised to test.</p>
            </CardBody>
          </Card>
        </aside>
      </form>
    </>
  );
}
