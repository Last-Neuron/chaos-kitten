import { Bomb, Shapes } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";

import { useProfile, useProfiles } from "../api/queries";
import { PROFILE_CATEGORIES, type AttackProfile, type Matcher, type ProfileSummary } from "../api/types";
import { PageHeader } from "../components/layout/PageHeader";
import { QueryErrorState } from "../components/layout/QueryErrorState";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { Drawer } from "../components/ui/Drawer";
import { EmptyState } from "../components/ui/EmptyState";
import { FilterChip } from "../components/ui/FilterChip";
import { RichText } from "../components/ui/RichText";
import { SearchInput } from "../components/ui/SearchInput";
import { SegmentedControl } from "../components/ui/SegmentedControl";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { Skeleton } from "../components/ui/Spinner";
import { TaxonomyChip } from "../components/ui/TaxonomyChip";
import { useDocumentTitle } from "../hooks/useDocumentTitle";
import { filterProfiles, groupByCategory, type ProfileFilter } from "../lib/filters";
import { formatNumber } from "../lib/format";
import { categoryLabel, CONFIDENCE_META } from "../lib/severity";

function ProfileCard({ profile, onOpen }: { profile: ProfileSummary; onOpen: () => void }) {
  return (
    <li className="card group relative flex flex-col p-4 transition-colors hover:border-line-strong">
      <div className="flex items-start justify-between gap-3">
        <h3 className="min-w-0 text-body-regular font-semibold">
          <button
            type="button"
            onClick={onOpen}
            aria-haspopup="dialog"
            className="text-left after:absolute after:inset-0 after:rounded-2xl after:content-[''] focus-visible:outline-none group-focus-within:underline"
          >
            {profile.name}
          </button>
        </h3>
        <SeverityBadge severity={profile.severity} />
      </div>
      <p className="mt-0.5 font-mono text-caption-1-regular text-subtle">{profile.id}</p>
      <p className="mt-2 line-clamp-2 text-body-2-regular text-muted">{profile.description}</p>
      <div className="mt-auto flex flex-wrap items-center gap-1.5 pt-3">
        <Badge mono>check: {profile.check}</Badge>
        {profile.cwe.slice(0, 2).map((c) => (
          <Badge key={c} mono>
            {c}
          </Badge>
        ))}
        {!profile.default_enabled ? <Badge tone="warning">opt-in</Badge> : null}
        {profile.experimental ? <Badge tone="info">experimental</Badge> : null}
        <span className="ml-auto text-caption-1-regular text-subtle tabular-nums">
          {profile.payload_count > 0
            ? `${formatNumber(profile.payload_count)} payload${profile.payload_count === 1 ? "" : "s"}`
            : "built-in oracle"}
        </span>
      </div>
    </li>
  );
}

function DetailBlock({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2.5">
      <h3 className="text-body-regular font-semibold">{title}</h3>
      {children}
    </section>
  );
}

function payloadText(value: unknown): string {
  return typeof value === "string" ? value : JSON.stringify(value);
}

function matcherSummary(m: Matcher): string {
  const parts: string[] = [];
  if (m.type === "header" && m.name) parts.push(`header ${m.name}`);
  if (m.values.length)
    parts.push(m.values.map((v) => (typeof v === "string" ? v : JSON.stringify(v))).join(m.condition === "and" ? "  AND  " : "  OR  "));
  if (m.threshold_ms) parts.push(`> baseline + ${m.threshold_ms} ms`);
  if (m.ratio) parts.push(`length differs by > ${Math.round(m.ratio * 100)}%`);
  return parts.join(" · ") || "(no values)";
}

function ProfileDetail({ profile }: { profile: AttackProfile }) {
  const t = profile.targets;
  const targetRows: [string, string[]][] = [
    ["Locations", t.locations],
    ["Fields", t.fields],
    ["JSON types", t.json_types],
    ["Methods", t.methods],
    ["Paths", t.paths],
    ["Content types", t.content_types],
  ];
  const destructive = profile.payloads.filter((p) => p.destructive).length;
  return (
    <div className="space-y-7">
      <RichText text={profile.description} />
      <dl className="grid grid-cols-2 gap-x-6 gap-y-3 rounded-xl border border-line px-4 py-3.5 text-body-2-regular sm:grid-cols-4">
        <div>
          <dt className="text-caption-1-regular text-subtle">Check</dt>
          <dd className="mt-0.5 font-mono">{profile.check}</dd>
        </div>
        <div>
          <dt className="text-caption-1-regular text-subtle">Category</dt>
          <dd className="mt-0.5">{categoryLabel(profile.category)}</dd>
        </div>
        <div>
          <dt className="text-caption-1-regular text-subtle">Confidence</dt>
          <dd className="mt-0.5">{CONFIDENCE_META[profile.confidence].label}</dd>
        </div>
        <div>
          <dt className="text-caption-1-regular text-subtle">Runs by default</dt>
          <dd className="mt-0.5">{profile.default_enabled ? "Yes" : "No — opt in"}</dd>
        </div>
      </dl>

      <DetailBlock title="Where it attacks">
        <dl className="divide-y divide-line rounded-xl border border-line text-body-2-regular">
          {targetRows.map(([label, values]) => (
            <div key={label} className="flex gap-4 px-4 py-2">
              <dt className="w-28 shrink-0 text-subtle">{label}</dt>
              <dd className="flex min-w-0 flex-wrap gap-1.5">
                {values.length ? (
                  values.map((v) => (
                    <Badge key={v} mono>
                      {v}
                    </Badge>
                  ))
                ) : (
                  <span className="text-subtle">any</span>
                )}
              </dd>
            </div>
          ))}
          {t.requires_auth !== null ? (
            <div className="flex gap-4 px-4 py-2">
              <dt className="w-28 shrink-0 text-subtle">Auth</dt>
              <dd>{t.requires_auth ? "Only endpoints that require auth" : "Only public endpoints"}</dd>
            </div>
          ) : null}
        </dl>
      </DetailBlock>

      <DetailBlock title={`Payloads (${profile.payloads.length})`}>
        {profile.payloads.length === 0 ? (
          <p className="text-body-2-regular text-muted">
            This profile uses the built-in <code className="font-mono text-fg">{profile.check}</code> oracle, which generates its own probes
            and compares every response with a benign baseline.
          </p>
        ) : (
          <>
            {destructive > 0 ? (
              <p className="flex items-center gap-2 text-body-2-regular text-muted">
                <Bomb className="size-4 text-danger" aria-hidden />
                {destructive} destructive payload{destructive === 1 ? " is" : "s are"} only sent when destructive mode is on.
              </p>
            ) : null}
            <ul className="divide-y divide-line overflow-hidden rounded-xl border border-line bg-code">
              {profile.payloads.map((p, i) => (
                <li key={i} className="flex items-baseline gap-3 px-3.5 py-1.5">
                  <span className="w-6 shrink-0 text-right font-mono text-caption-2-regular text-subtle tabular-nums">{i + 1}</span>
                  <div className="min-w-0 flex-1">
                    <code className="font-mono text-body-2-regular break-all text-fg">{payloadText(p.value)}</code>
                    {p.description ? <p className="mt-0.5 text-caption-1-regular text-subtle">{p.description}</p> : null}
                    {p.expect ? (
                      <p className="mt-0.5 text-caption-1-regular text-subtle">
                        expects <code className="font-mono text-muted">{p.expect}</code>
                      </p>
                    ) : null}
                  </div>
                  {p.destructive ? <Badge tone="danger">destructive</Badge> : null}
                </li>
              ))}
            </ul>
          </>
        )}
      </DetailBlock>

      {profile.matchers.length > 0 ? (
        <DetailBlock title={`Matchers (${profile.matchers_condition === "and" ? "all must match" : "any may match"})`}>
          <ul className="space-y-2">
            {profile.matchers.map((m, i) => (
              <li key={i} className="rounded-xl border border-line px-3.5 py-2.5 text-body-2-regular">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="brand" mono>
                    {m.type}
                  </Badge>
                  <Badge mono>part: {m.part}</Badge>
                  {m.negative ? <Badge tone="warning">negative</Badge> : null}
                  {m.baseline_absent ? <Badge tone="success">absent from baseline</Badge> : null}
                  {m.case_insensitive && (m.type === "word" || m.type === "regex") ? <Badge>case-insensitive</Badge> : null}
                </div>
                <code className="mt-2 block font-mono text-caption-1-regular break-all text-muted">{matcherSummary(m)}</code>
              </li>
            ))}
          </ul>
        </DetailBlock>
      ) : null}

      <DetailBlock title="Remediation">
        <div className="rounded-2xl bg-surface-2 px-4 py-3.5">
          <RichText text={profile.remediation} />
        </div>
      </DetailBlock>

      {profile.cwe.length || profile.owasp.length ? (
        <DetailBlock title="Classification">
          <div className="flex flex-wrap gap-1.5">
            {profile.cwe.map((c) => (
              <TaxonomyChip key={c} value={c} kind="cwe" size="md" />
            ))}
            {profile.owasp.map((o) => (
              <TaxonomyChip key={o} value={o} kind="owasp" size="md" />
            ))}
          </div>
        </DetailBlock>
      ) : null}

      {profile.references.length > 0 ? (
        <DetailBlock title="References">
          <ul className="space-y-1 text-body-regular">
            {profile.references.map((r) => (
              <li key={r}>
                <a href={r} target="_blank" rel="noreferrer" className="link break-all">
                  {r}
                </a>
              </li>
            ))}
          </ul>
        </DetailBlock>
      ) : null}

      {Object.keys(profile.options).length > 0 ? (
        <DetailBlock title="Options">
          <CodeBlock code={JSON.stringify(profile.options, null, 2)} label="options" maxHeight="14rem" />
        </DetailBlock>
      ) : null}
    </div>
  );
}

function ProfileDrawer({ id, summary, onClose }: { id: string | null; summary: ProfileSummary | null; onClose: () => void }) {
  const profile = useProfile(id);
  if (!id) return null;
  return (
    <Drawer
      open
      onClose={onClose}
      width="md"
      title={summary?.name ?? profile.data?.name ?? id}
      subtitle={<span className="font-mono text-body-2-regular">{id}</span>}
      header={
        summary ? (
          <div className="mt-3 flex flex-wrap gap-2">
            <SeverityBadge severity={summary.severity} size="md" />
            <Badge size="md">{categoryLabel(summary.category)}</Badge>
            {summary.tags.map((t) => (
              <Badge key={t} size="md" tone="brand">
                #{t}
              </Badge>
            ))}
          </div>
        ) : null
      }
    >
      {profile.isPending ? (
        <div className="space-y-3" aria-busy>
          <Skeleton className="h-16" />
          <Skeleton className="h-40" />
        </div>
      ) : profile.isError ? (
        <QueryErrorState error={profile.error} compact notFoundTitle="Profile not found" />
      ) : (
        <ProfileDetail profile={profile.data} />
      )}
    </Drawer>
  );
}

export function ProfilesPage() {
  useDocumentTitle("Attack profiles");
  const profiles = useProfiles();
  const [params, setParams] = useSearchParams();
  const [filter, setFilter] = useState<ProfileFilter>({ q: "", category: "", availability: "all" });
  const openId = params.get("profile");
  const list = useMemo(() => profiles.data ?? [], [profiles.data]);
  const visible = useMemo(() => filterProfiles(list, filter), [list, filter]);
  const groups = useMemo(() => groupByCategory(visible, PROFILE_CATEGORIES), [visible]);
  const categoryCounts = useMemo(() => {
    const out: Record<string, number> = {};
    for (const p of list) out[p.category] = (out[p.category] ?? 0) + 1;
    return out;
  }, [list]);
  const setOpen = (id: string | null) => {
    const next = new URLSearchParams(params);
    if (id) next.set("profile", id);
    else next.delete("profile");
    setParams(next, { replace: id === null });
  };

  return (
    <>
      <PageHeader
        title="Attack profiles"
        description={
          <>
            What each profile attacks, the payloads it sends and how responses are judged. Add your own with{" "}
            <code className="font-mono text-fg">chaos-kitten profiles new</code>.
          </>
        }
      />
      <div>
        <div className="mb-6 space-y-3">
          <div className="flex flex-col gap-3 md:flex-row md:items-center">
            <SearchInput
              value={filter.q}
              onChange={(q) => {
                setFilter({ ...filter, q });
              }}
              label="Search profiles"
              placeholder="Search name, id, CWE, tag…"
              className="md:w-80"
            />
            <SegmentedControl
              size="sm"
              label="Availability"
              value={filter.availability}
              onChange={(availability) => {
                setFilter({ ...filter, availability });
              }}
              options={[
                { value: "all", label: "All" },
                { value: "enabled", label: "On by default" },
                { value: "optional", label: "Opt-in" },
              ]}
            />
            <p className="text-body-2-regular text-subtle md:ml-auto" aria-live="polite">
              {profiles.data ? `${visible.length} of ${list.length} profiles` : null}
            </p>
          </div>
          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Category">
            <FilterChip
              pressed={filter.category === ""}
              onClick={() => {
                setFilter({ ...filter, category: "" });
              }}
            >
              All categories
            </FilterChip>
            {PROFILE_CATEGORIES.filter((c) => categoryCounts[c]).map((c) => (
              <FilterChip
                key={c}
                pressed={filter.category === c}
                count={categoryCounts[c] ?? 0}
                onClick={() => {
                  setFilter({ ...filter, category: filter.category === c ? "" : c });
                }}
              >
                {categoryLabel(c)}
              </FilterChip>
            ))}
          </div>
        </div>
        <div>
          {profiles.isPending ? (
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3" aria-busy>
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <Skeleton key={i} className="h-36 rounded-2xl" />
              ))}
            </div>
          ) : profiles.isError ? (
            <QueryErrorState
              error={profiles.error}
              onRetry={() => {
                void profiles.refetch();
              }}
            />
          ) : groups.length === 0 ? (
            <EmptyState
              compact
              icon={<Shapes className="size-6" aria-hidden />}
              title="No profiles match"
              description="Nothing in the toy box fits those filters."
            />
          ) : (
            <div className="space-y-8">
              {groups.map(([category, items]) => (
                <section key={category} aria-labelledby={`cat-${category}`}>
                  <h2 id={`cat-${category}`} className="mb-3 flex items-center gap-2 text-title-3-semibold">
                    {categoryLabel(category)}
                    <span className="text-body-regular text-subtle tabular-nums">{items.length}</span>
                  </h2>
                  <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                    {items.map((p) => (
                      <ProfileCard
                        key={p.id}
                        profile={p}
                        onOpen={() => {
                          setOpen(p.id);
                        }}
                      />
                    ))}
                  </ul>
                </section>
              ))}
            </div>
          )}
        </div>
      </div>
      <ProfileDrawer
        id={openId}
        summary={list.find((p) => p.id === openId) ?? null}
        onClose={() => {
          setOpen(null);
        }}
      />
    </>
  );
}
