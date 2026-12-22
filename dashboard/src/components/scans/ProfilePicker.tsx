import { useMemo, useState } from "react";

import { PROFILE_CATEGORIES, type ProfileSummary } from "../../api/types";
import { cn } from "../../lib/cn";
import { filterProfiles, groupByCategory } from "../../lib/filters";
import { categoryLabel } from "../../lib/severity";
import { Badge } from "../ui/Badge";
import { Checkbox } from "../ui/Checkbox";
import { SearchInput } from "../ui/SearchInput";
import { SeverityBadge } from "../ui/SeverityBadge";

/** Multi-select of attack profiles, grouped by category, with search and bulk actions. */
export function ProfilePicker({
  profiles,
  selected,
  onChange,
  error,
}: {
  profiles: readonly ProfileSummary[];
  selected: readonly string[];
  onChange: (ids: string[]) => void;
  error?: string | undefined;
}) {
  const [q, setQ] = useState("");
  const visible = useMemo(() => filterProfiles(profiles, { q, category: "", availability: "all" }), [profiles, q]);
  const groups = useMemo(() => groupByCategory(visible, PROFILE_CATEGORIES), [visible]);
  const chosen = new Set(selected);
  const defaults = profiles.filter((p) => p.default_enabled).map((p) => p.id);

  const setMany = (ids: string[], on: boolean) => {
    const next = new Set(selected);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    // Keep a stable order (the server order).
    onChange(profiles.filter((p) => next.has(p.id)).map((p) => p.id));
  };

  const bulk = (label: string, ids: string[]) => (
    <button
      type="button"
      onClick={() => {
        onChange(ids);
      }}
      className="rounded-md px-2 py-1 text-body-2-regular font-medium text-fg hover:bg-surface-2"
    >
      {label}
    </button>
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <SearchInput value={q} onChange={setQ} label="Search profiles" placeholder="Filter by name, id, CWE, tag…" className="sm:w-72" />
        <div className="flex flex-wrap items-center gap-1 sm:ml-auto">
          {bulk("Defaults", defaults)}
          {bulk("All", profiles.map((p) => p.id))}
          {bulk("None", [])}
          <span className="ml-1 text-body-2-regular text-subtle tabular-nums" aria-live="polite">
            {selected.length}/{profiles.length} selected
          </span>
        </div>
      </div>
      <div
        className={cn("max-h-[26rem] space-y-1 overflow-y-auto rounded-2xl border p-2", error ? "border-danger" : "border-line")}
        role="group"
        aria-label="Attack profiles"
      >
        {groups.length === 0 ? <p className="px-3 py-6 text-center text-body-regular text-subtle">No profiles match “{q}”.</p> : null}
        {groups.map(([category, items]) => {
          const ids = items.map((p) => p.id);
          const count = ids.filter((id) => chosen.has(id)).length;
          return (
            <fieldset key={category} className="rounded-lg">
              <legend className="sr-only">{categoryLabel(category)}</legend>
              <div className="sticky top-0 z-10 flex items-center rounded-lg bg-surface-2 px-2.5 py-2">
                <Checkbox
                  checked={count === ids.length}
                  indeterminate={count > 0 && count < ids.length}
                  onChange={(on) => {
                    setMany(ids, on);
                  }}
                  label={
                    <span className="font-semibold">
                      {categoryLabel(category)} <span className="font-normal text-subtle tabular-nums">{count}/{ids.length}</span>
                    </span>
                  }
                />
              </div>
              <ul className="grid gap-x-2 sm:grid-cols-2">
                {items.map((p) => (
                  <li key={p.id} className="rounded-lg px-2.5 py-2 hover:bg-surface-2">
                    <Checkbox
                      className="w-full"
                      checked={chosen.has(p.id)}
                      onChange={(on) => {
                        setMany([p.id], on);
                      }}
                      labelClassName="flex-1"
                      label={
                        <span className="flex min-w-0 flex-col">
                          <span className="flex items-center gap-2">
                            <span className="truncate font-medium">{p.name}</span>
                            <SeverityBadge severity={p.severity} className="ml-auto" />
                          </span>
                          <span className="mt-0.5 flex items-center gap-1.5 text-caption-1-regular text-subtle">
                            <span className="truncate font-mono">{p.id}</span>
                            {!p.default_enabled ? <Badge tone="warning">opt-in</Badge> : null}
                            {p.experimental ? <Badge tone="info">experimental</Badge> : null}
                          </span>
                        </span>
                      }
                    />
                  </li>
                ))}
              </ul>
            </fieldset>
          );
        })}
      </div>
      {error ? <p className="text-body-2-regular font-medium text-danger">{error}</p> : null}
    </div>
  );
}
