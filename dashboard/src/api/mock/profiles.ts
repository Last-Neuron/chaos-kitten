/**
 * Built-in attack profiles of the mock backend: the real ones.
 *
 * `builtinProfiles.ts` is generated from `chaos_kitten/profiles/builtin/*.yaml`
 * by `scripts/gen_dashboard_profiles.py` (CI checks it is up to date), so the
 * mock lists exactly the profiles `chaos-kitten serve` does.
 */
import type { AttackProfile, ProfileSummary } from "../types";
import { BUILTIN_PROFILES } from "./builtinProfiles";

export const PROFILES: AttackProfile[] = BUILTIN_PROFILES;

export function profileSummaries(): ProfileSummary[] {
  return PROFILES.map((p) => ({
    id: p.id,
    name: p.name,
    category: p.category,
    check: p.check,
    severity: p.severity,
    description: p.description,
    tags: p.tags,
    cwe: p.cwe,
    owasp: p.owasp,
    default_enabled: p.default_enabled,
    experimental: p.experimental,
    payload_count: p.payloads.length,
  }));
}
