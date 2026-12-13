---
title: Tuning false positives
description: Read confidence levels, fix the spec and config issues that cause most noise, and exclude, override or filter rules and endpoints.
order: 5
---

# Tuning false positives

Every finding has a confidence level, and most noise is `tentative`. Start by
reading the confidence, then fix causes before you hide symptoms.

| Confidence | Meaning | What to do |
| --- | --- | --- |
| `certain` | The issue was demonstrated: a file was read, an injected command ran, another user's object came back. | Fix it. |
| `firm` | Strong evidence compared against a baseline, for example a database error that only the payload triggers. | Verify quickly with the `curl` command, then fix. |
| `tentative` | A heuristic signal, such as a response that looks like it contains sensitive data. | Review. Often fine to filter out in CI. |

## Fix the cause first

Most false positives come from a spec or config that does not match the API.

- **`auth.missing` on a public endpoint.** The spec says the endpoint needs
  authentication but it does not. Mark it public in the spec
  (`security: []`), which is also better documentation.
- **`auth.unauthenticated_sensitive` (info, tentative).** A public endpoint
  returns data that looks sensitive. If it is meant to be public, mark it so in
  the spec or filter `tentative` findings.
- **`bola.enumeration` (tentative).** Without a second user, the BOLA check can
  only see that neighbouring ids return different objects. Add a `user_b`
  identity: then it either proves cross-user access (`bola.cross_user`,
  certain) or stays quiet. See [Authentication](authentication.md).
- **`bola.cross_user` everywhere.** `user_b` is probably an admin, or the
  objects are shared by design. Use two ordinary users with the same role.
- **Host-wide header and cookie findings.** These are reported once per host.
  If a gateway in front of staging behaves differently from production, scan
  through the same gateway as production.
- **Unstable endpoints.** Boolean-based SQL and NoSQL injection checks first
  repeat the baseline and skip endpoints whose responses change on their own.
  Timestamps or random ids inside responses are fine; responses that differ in
  status or most of their content are skipped.
- **Wrong request values.** If baselines get `400` or `404`, attacks never
  reach the interesting code and some checks skip the endpoint. Add `example`
  values to the spec.

## Filter by confidence

```yaml
reporting:
  min_confidence: firm
```

or `--min-confidence firm`. Reports leave out less certain findings; the
GitHub Action uses `firm` by default.

## Exclude rules and endpoints

Skip profiles by id, category, check or tag:

```yaml
scan:
  exclude_profiles:
    - rate-limit          # by id
    - misconfiguration    # by category
```

Skip endpoints:

```yaml
scan:
  exclude_endpoints:
    - "GET /health"
    - "* /internal/*"
```

Turn off whole families:

```yaml
scan:
  passive_checks: false   # headers, banners, cookies, errors, secrets, sensitive data
  cors_checks: false
```

The passive checks cannot be turned off one by one in 1.0. Use
`min_confidence`, or filter the JSON report by `rule_id`.

## Override a built-in profile

A profile in one of your `scan.profile_dirs` with the same `id` as a built-in
replaces it. Copy the built-in from
[`chaos_kitten/profiles/builtin/`](../../chaos_kitten/profiles/builtin/), then
change what you need: a lower `severity`, narrower `targets`, fewer payloads,
or `default_enabled: false`.

```yaml
scan:
  profile_dirs: [./security/profiles]
```

```bash
chaos-kitten profiles validate ./security/profiles
```

See [Writing profiles](writing-profiles.md).

## Let the LLM assistant review findings

With the [LLM assistant](llm-assistant.md) enabled, triage reviews each
finding's evidence and may lower the confidence of a likely false positive to
`tentative`, tagging it `ai-confidence-lowered`. It never removes findings,
never raises severity and never changes evidence, so a `min_confidence: firm`
filter then hides them.

## Track known issues across runs

Finding ids are stable fingerprints of rule, method, path, parameter location
and parameter name, so the same issue keeps the same id in every scan.

- In GitHub code scanning, dismiss an alert as "false positive" or "won't
  fix". The SARIF fingerprint keeps it dismissed in later runs.
- Elsewhere, keep a list of accepted ids and filter the JSON report:

```bash
jq --slurpfile ok accepted-ids.json \
  '[.findings[] | select(.id as $id | $ok[0] | index($id) | not)]' \
  chaos-kitten-reports/chaos-kitten-report.json
```

A built-in ignore file is not part of 1.0 (see the [roadmap](../project/roadmap.md)).

## Report a false positive

If a finding is wrong and none of the above explains it, please open a
[false positive issue](https://github.com/Last-Neuron/chaos-kitten/issues/new?template=false_positive.yml)
with the rule id, the confidence and a redacted request and response. Do not
include real credentials or data from a system you do not own.
