---
title: Writing profiles
description: Add your own attack profiles in YAML, tune the built-in checks with options, and validate profiles before a scan.
order: 9
---

# Writing profiles

An attack profile is a YAML file that tells Chaos Kitten what to send, where
to send it, and which check decides whether the response proves a problem.
The built-in profiles live in
[`chaos_kitten/profiles/builtin/`](../../chaos_kitten/profiles/builtin/); the
full list is on the [rules reference](../reference/rules.md).

A profile does one of two things:

- **Uses a built-in check** (`check: sqli`, `check: bola`, ...). The check
  holds the detection logic, and the profile supplies metadata, targets,
  payloads and `options`. Use this to tune an existing class of test.
- **Uses the `generic` check** with declarative `matchers`. Use this for a
  class Chaos Kitten does not cover yet, when an error string or response
  difference is enough evidence.

## A first profile

Put profiles in a directory of their own and point the config at it:

```yaml
# chaos-kitten.yaml
scan:
  profile_dirs: ["./profiles"]
```

`profiles/ldap-injection.yaml`:

```yaml
schema_version: 2
id: ldap-injection
name: LDAP Injection (error-based)
category: injection
check: generic
severity: high
confidence: firm
description: >-
  Injects LDAP filter metacharacters into string parameters and reports LDAP
  error messages that are absent from the baseline response.
cwe: [CWE-90]
owasp: ["API8:2023 Security Misconfiguration"]
targets:
  locations: [query, body]
  json_types: [string]
  fields: ["*user*", "*name*", "*filter*", "*search*", "q"]
payloads:
  - "*)(uid=*"
  - value: ")(cn=*))(|(cn=*"
    description: Unbalanced filter that breaks the surrounding query.
matchers:
  - type: regex
    part: body
    values:
      - "InvalidSearchFilterException"
      - "Bad search filter"
      - "LDAPException"
      - "ldap_search\\(\\)"
remediation: >-
  Escape untrusted input with an LDAP filter encoder before building search
  filters, or use a library that builds filters from structured values.
references:
  - https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html
tags: [injection, ldap]
```

Check it, then run it alone:

```bash
chaos-kitten profiles validate ./profiles
chaos-kitten scan --profile ldap-injection --dry-run
chaos-kitten scan --profile ldap-injection
```

Findings from a generic profile use the rule id `<profile-id>.match`, here
`ldap-injection.match`.

## How profiles are loaded and selected

- Built-in profiles load first, then each directory in `scan.profile_dirs` in
  order. Every `*.yaml` and `*.yml` file in a directory is read.
- A profile with the same `id` as an earlier one replaces it. That is how you
  override a built-in: copy it into your directory and edit it.
- With no `scan.profiles` (and no `--profile`), every profile with
  `default_enabled: true` runs.
- `scan.profiles` / `--profile` selects profiles by id, category, check or
  tag, and opts in profiles that are disabled by default. `--profile ldap`
  matches the example above through its tag.
- `scan.exclude_profiles` / `--exclude-profile` removes matches afterwards.
- An invalid file stops the scan with the file name and the offending field.

## Field reference

| Field | Required | Default | Meaning |
| --- | --- | --- | --- |
| `schema_version` | no | `2` | Must be `2` when present. |
| `id` | yes | | Lowercase letters, digits and dashes, 2 to 64 characters. Unique. |
| `name` | yes | | Finding title. |
| `category` | yes | | One of `injection`, `xss`, `access-control`, `authentication`, `data-exposure`, `misconfiguration`, `business-logic`, `ssrf`, `file-handling`, `cryptography`, `resource-consumption`, `other`. |
| `check` | no | `generic` | The check that runs the profile. See the [rules reference](../reference/rules.md#checks). |
| `severity` | yes | | `critical`, `high`, `medium`, `low` or `info`. |
| `confidence` | no | `firm` | `certain`, `firm` or `tentative`: the confidence of a match. |
| `description` | yes | | What is tested. The first line goes into the finding description. |
| `cwe` | no | `[]` | `CWE-90`, or a bare number (`90`), which becomes `CWE-90`. |
| `owasp` | no | `[]` | Free-text OWASP references, copied to findings. |
| `targets` | no | see below | Which endpoints and parameters to test. |
| `payloads` | generic: yes | `[]` | Values to inject. |
| `matchers` | generic: yes | `[]` | What counts as a hit. A `generic` profile without matchers is rejected. |
| `matchers_condition` | no | `or` | `or`: any matcher fires. `and`: all must fire. |
| `remediation` | yes | | How to fix it. Shown in every report. |
| `references` | no | `[]` | Links. |
| `tags` | no | `[]` | Extra selectors for `--profile`. |
| `default_enabled` | no | `true` | `false` runs the profile only when selected by name, category or tag. |
| `experimental` | no | `false` | Marks the profile as experimental in listings. It does not change how it runs. |
| `options` | no | `{}` | Check-specific settings. See [Tuning built-in checks](#tuning-built-in-checks). |

Unknown keys are errors, so a typo such as `matcher:` fails validation instead
of being ignored.

## Targets

`targets` narrows where a profile runs. Every filter you set must match; an
empty list means "any".

| Field | Default | Matches |
| --- | --- | --- |
| `locations` | `[query, body, path]` | Where the parameter lives: `path`, `query`, `header`, `cookie`, `body`. |
| `json_types` | any | The parameter's schema type (`string`, `integer`, `number`, `boolean`, ...). `number` also accepts `integer`. |
| `fields` | any | Globs over the parameter name. |
| `methods` | any | HTTP methods, for example `[POST, PUT]`. |
| `paths` | any | Globs over the path template, with and without the server base path, for example `"*/login*"`. |
| `content_types` | any | Globs over the request body media types the operation accepts, for example `application/xml`. An operation without a body never matches. |
| `requires_auth` | any | `true`: only endpoints that declare security. `false`: only public ones. |

Field names are normalized before matching: `userId`, `User-ID` and `user.id`
all become `user_id` (and `userid`), and globs are compared in lowercase. For
JSON body fields the pointer `/user/email` is matched as `user_email` and as
its last member, `email`. Use globs for partial matches: `"*id"` matches
`user_id`, while `id` alone does not.

Credentials are never injection points: the parameters and headers that carry
your configured authentication are left alone.

## Payloads

A payload is a plain value or a mapping:

```yaml
payloads:
  - "' OR '1'='1"                 # shorthand for {value: ...}
  - value: {"$ne": null}          # objects stay objects in JSON bodies
    description: Operator injection.
  - value: "'; DROP TABLE users;--"
    destructive: true
```

| Key | Meaning |
| --- | --- |
| `value` | What to inject. JSON and GraphQL bodies receive it as-is; other locations receive its text form. |
| `destructive` | `true` if sending it could change or destroy data. Removed from the scan unless destructive mode is on. |
| `description` | Why the payload is there. |
| `expect` | A note on what a vulnerable response looks like, for readers. Checks do not use it. |

How many payloads run per injection point depends on the intensity: 3 at
`low`, 10 at `medium` (the default) and all of them at `high`. Put the most
telling payloads first.

With `safety.destructive_mode: false` (the default), payloads marked
`destructive: true` are dropped before the checks run, and a profile whose
payloads are all destructive is skipped. Mark anything that writes, deletes,
or could exhaust the target, and see [Scope and safety](scope-and-safety.md).

The built-in `xss` check replaces the placeholder `ck1337xss` in its payloads
with a canary that is unique to each attack case, so a reflection can be
traced back to the parameter that caused it. Keep the placeholder if you write your own `check: xss`
profile.

## Matchers

Matchers belong to the `generic` check. Each matcher looks at the attack
response, usually next to the benign baseline response recorded for the same
endpoint before any attack.

| Type | Fires when | Needs |
| --- | --- | --- |
| `word` | A literal string from `values` appears in `part`. | `values` |
| `regex` | A regular expression from `values` matches `part`. | `values` |
| `status` | The status code is in `values`. | `values` |
| `header` | Header `name` is present, or one of its values matches a regex in `values`. | `name` |
| `reflection` | The payload appears verbatim in the response body. | |
| `time` | The response is at least `threshold_ms` slower than the baseline (or slower than `threshold_ms` when there is no baseline). | `threshold_ms` (100 or more) |
| `length_diff` | The body length differs from the baseline by at least `ratio` (default `0.2`, 20%). Needs a baseline. | |

| Key | Default | Meaning |
| --- | --- | --- |
| `values` | `[]` | Strings, patterns or status codes. Regexes are compiled when the profile loads, so a bad one fails validation. |
| `part` | `body` | `body`, `headers` or `all`, for `word` and `regex`. |
| `condition` | `or` | Within one matcher: `or` needs any value, `and` needs all of them. |
| `negative` | `false` | Invert the matcher: it fires when the value is absent. |
| `case_insensitive` | `true` | For `word`, `regex` and `header`. |
| `baseline_absent` | `true` | For `word`, `regex`, `header` and `reflection`: a hit counts only if the same matcher does not also hit the baseline response. |
| `name` | | Header name, for `header`. |
| `threshold_ms` | | For `time`. |
| `ratio` | `0.2` | For `length_diff`. |

`baseline_absent` is the main false-positive guard: an error string that the
endpoint always returns, or a word that is part of its normal output, never
fires. Leave it on unless you have a reason.

A match that rests only on `status` matchers is reported at `info` severity
and `tentative` confidence, whatever the profile says. A status code alone is
weak evidence; pair it with a `word` or `regex` matcher.

### What the generic check does

For each endpoint and injection point that the targets select, the check
sends the payloads in order, up to the intensity cap. It evaluates the
matchers after each response and stops at the first hit, so each injection
point produces at most one finding. The finding records which matchers fired,
the attack exchange and the baseline exchange.

## Tuning built-in checks

Profiles that use a built-in check accept `options`. Override a built-in by
copying it into your profile directory with the same `id`, or add a second
profile with a new `id` and the same `check`.

| Check | Option | Default | Effect |
| --- | --- | --- | --- |
| `auth_missing` | `min_body_similarity` | `0.9` | How similar the unauthenticated response must be to the authenticated one before it counts as served without auth. |
| `bola` | `id_field_patterns` | `id`, `*_id`, `*id`, `uuid`, `guid`, ... | Names of parameters treated as object identifiers. |
| `mass_assignment` | `privileged_fields` | `role: admin`, `is_admin: true`, ... | Field and value pairs added to JSON `POST`/`PUT`/`PATCH` bodies. Fields the schema already declares are skipped. |
| `jwt` | `mutations` | `alg_none`, `signature_strip` (the built-in profile adds `signature_corrupt`) | Token mutations to try. |
| `jwt` | `weak_secrets` | a short built-in list | HS256 secrets tried offline against the token. |
| `cors` | `test_origins` | `https://ck-evil.example.com`, `null` | Origins sent in the `Origin` header. |
| `http_methods` | `probe_methods` | `TRACE`, `TRACK` | Methods to probe. Only `TRACE` and `TRACK` are used; other values are ignored. |
| `rate_limit` | `burst` | `12` | Requests sent in the burst. |

Open the built-in YAML for the full default lists. The `xss`, `sqli`,
`nosqli`, `command_injection`, `path_traversal`, `ssrf`, `ssti`,
`open_redirect` and `xxe` checks take their payloads from the profile and
their detection logic from code; extra payloads are welcome, but the check
decides what counts as proof. See [Detection model](../concepts/detection-model.md).

## Validate and test

```bash
chaos-kitten profiles validate ./profiles   # exit 0 when every file is valid
chaos-kitten profiles list                  # what a scan would load
chaos-kitten profiles show ldap-injection   # one profile, after defaults
```

`profiles validate` reports every invalid file with the field at fault and
exits with code 2 if any file is invalid, so it works as a CI step.

To see the requests a profile would produce, run
`chaos-kitten scan --profile <id> --dry-run`. To test detection, run it
against an API you control. The [lab](../getting-started/quickstart.md) is a
good place to start, and a small local app that returns the error you match
on is better still.

Validation is strict on purpose:

- files are parsed with a safe YAML loader, and a file over 1 MiB is rejected;
- unknown keys, invalid ids, bad CWE ids and invalid regexes are errors;
- `check` must be a known check id.

## Payload hygiene

Payloads are sent to real systems, so keep them boring:

- Only name hosts you are allowed to: `example.com`, `example.org`,
  `example.net`, `*.invalid`, or the target itself. Never point a payload at a
  real third-party host. Probes that must reach an outside server
  (out-of-band callbacks) are not supported in 1.0.
- No real credentials, tokens or personal data, not even expired ones.
- Mark anything that writes, deletes, shuts down or floods as
  `destructive: true`.
- Prefer payloads whose effect is visible in the response (an error, a
  reflected canary) over payloads that only cause side effects.

## Contributing a built-in profile

Open a [new profile request](https://github.com/Last-Neuron/chaos-kitten/issues/new?template=new_profile.yml)
first if you want feedback on the idea. A pull request that adds a built-in
profile should:

- add the YAML file to `chaos_kitten/profiles/builtin/`;
- pass `chaos-kitten profiles validate chaos_kitten/profiles/builtin` and
  `make check`, which includes the payload safety tests in
  `tests/profiles/`;
- include a test that shows a hit on a vulnerable response and no hit on a
  safe one;
- keep the lab benchmark clean: `make test-e2e` must not report new findings
  on the lab's safe endpoints.

See [CONTRIBUTING.md](../../CONTRIBUTING.md) for the rest of the process.
