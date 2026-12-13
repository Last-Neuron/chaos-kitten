import type { AuthKind, IdentityForm, ScanFormErrors } from "../../lib/scanForm";
import { Field } from "../ui/Field";
import { SegmentedControl } from "../ui/SegmentedControl";

const KINDS: { value: AuthKind; label: string }[] = [
  { value: "none", label: "None" },
  { value: "bearer", label: "Bearer token" },
  { value: "api_key", label: "API key" },
  { value: "basic", label: "Basic auth" },
];

export function IdentityFields({
  identity,
  onChange,
  errors,
  prefix,
  label,
  allowNone = true,
}: {
  identity: IdentityForm;
  onChange: (identity: IdentityForm) => void;
  errors: ScanFormErrors;
  prefix: "auth" | "authB";
  label: string;
  allowNone?: boolean;
}) {
  const set = (patch: Partial<IdentityForm>) => {
    onChange({ ...identity, ...patch });
  };
  return (
    <div className="space-y-4">
      <SegmentedControl
        label={label}
        value={identity.kind}
        onChange={(kind) => {
          set({ kind });
        }}
        options={allowNone ? KINDS : KINDS.filter((k) => k.value !== "none")}
        size="sm"
      />
      {identity.kind === "bearer" ? (
        <Field label="Token" required error={errors[`${prefix}.token`]} hint="Sent as Authorization: Bearer <token>. Redacted in reports and audit logs.">
          {(p) => (
            <input
              {...p}
              type="password"
              autoComplete="off"
              spellCheck={false}
              className="field-input font-mono"
              value={identity.token}
              onChange={(e) => {
                set({ token: e.target.value });
              }}
              placeholder="eyJhbGciOi…"
            />
          )}
        </Field>
      ) : null}
      {identity.kind === "api_key" ? (
        <div className="grid gap-4 sm:grid-cols-[1fr_1fr_9rem]">
          <Field label="Name" required error={errors[`${prefix}.apiKeyName`]}>
            {(p) => (
              <input
                {...p}
                className="field-input font-mono"
                value={identity.apiKeyName}
                onChange={(e) => {
                  set({ apiKeyName: e.target.value });
                }}
                placeholder="X-API-Key"
              />
            )}
          </Field>
          <Field label="Value" required error={errors[`${prefix}.apiKeyValue`]}>
            {(p) => (
              <input
                {...p}
                type="password"
                autoComplete="off"
                className="field-input font-mono"
                value={identity.apiKeyValue}
                onChange={(e) => {
                  set({ apiKeyValue: e.target.value });
                }}
              />
            )}
          </Field>
          <Field label="Sent in">
            {(p) => (
              <select
                {...p}
                className="field-input"
                value={identity.apiKeyLocation}
                onChange={(e) => {
                  set({ apiKeyLocation: e.target.value as IdentityForm["apiKeyLocation"] });
                }}
              >
                <option value="header">Header</option>
                <option value="query">Query</option>
                <option value="cookie">Cookie</option>
              </select>
            )}
          </Field>
        </div>
      ) : null}
      {identity.kind === "basic" ? (
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Username" required error={errors[`${prefix}.username`]}>
            {(p) => (
              <input
                {...p}
                autoComplete="off"
                className="field-input"
                value={identity.username}
                onChange={(e) => {
                  set({ username: e.target.value });
                }}
              />
            )}
          </Field>
          <Field label="Password" required error={errors[`${prefix}.password`]}>
            {(p) => (
              <input
                {...p}
                type="password"
                autoComplete="off"
                className="field-input"
                value={identity.password}
                onChange={(e) => {
                  set({ password: e.target.value });
                }}
              />
            )}
          </Field>
        </div>
      ) : null}
    </div>
  );
}
