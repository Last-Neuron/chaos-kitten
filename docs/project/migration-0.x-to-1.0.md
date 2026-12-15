---
title: Migrating from 0.x
description: What changed between the pre-1.0 versions and 1.0, and how to move configs, scripts, custom toys and CI jobs.
order: 5
---

# Migrating from 0.x to 1.0

Chaos Kitten 1.0 is a rewrite. The 0.x versions were an LLM agent built on
LangChain and LangGraph; 1.0 is a deterministic scanner with an optional AI
assistant. Most 0.x configuration files keep working because they are
migrated on load, but command-line flags, attack "toys", report file names and
the Python API changed.

## Checklist

1. Install 1.0 and run your existing config through a dry run. Every migrated
   key prints a warning that names its replacement:

   ```bash
   pipx install chaos-kitten
   chaos-kitten scan -c chaos-kitten.yaml --dry-run
   ```

2. Update the config file using those warnings, or start fresh with
   `chaos-kitten init` or
   [`examples/chaos-kitten.example.yaml`](../../examples/chaos-kitten.example.yaml).
   Add `version: 1` at the top.
3. Replace renamed CLI flags in scripts and CI (table below).
4. Convert custom toys to profiles, point `scan.profile_dirs` at them, and run
   `chaos-kitten profiles validate <dir>`.
5. If you want the AI features, install the `ai` extra:
   `pipx install "chaos-kitten[ai]"`. Without it, scans run fully offline.
6. In GitHub Actions, switch to `uses: Last-Neuron/chaos-kitten@v1` and read
   report paths from the action outputs.

## Configuration keys

The 1.0 config has the sections `target`, `auth`, `executor`, `safety`,
`scan`, `llm` and `reporting`, and rejects unknown keys. The loader rewrites
these 0.x keys automatically and warns about each one:

| 0.x | 1.0 |
| --- | --- |
| `target.openapi_spec` | `target.spec` |
| `target.graphql_schema` | `target.spec` with `target.spec_format: graphql` |
| `target.type: graphql` | `target.spec_format: graphql` (`rest` and `openapi` are dropped) |
| `target.auth`, or a single top-level `auth` | `auth.identities.default` |
| `auth.type: oauth` / `oauth2` | `type: oauth2_client_credentials` |
| `auth.type: apikey` / `api-key` | `type: api_key` |
| `auth.totp_endpoint`, `auth.totp_field` | the identity's `login` flow (see [Authentication](../guides/authentication.md)) |
| `agent.llm_provider`, `agent.model`, `agent.temperature` | `llm.provider`, `llm.model`, `llm.temperature` |
| `executor.concurrent_requests` | `executor.max_concurrency` |
| `executor.timeout: 30` (a number) | `executor.timeout: {read: 30, total: 60}` |
| `reporting.format` | `reporting.formats` (a list) |
| `reporting.output_path` | `reporting.output_dir` |
| `reporting.include_remediation` | removed; remediation is always included |
| `toys.enabled`, `toys.disabled` | `scan.profiles`, `scan.exclude_profiles` |
| `state_machine.enabled` | `scan.stateful` |
| `execution.interactive` | `scan.interactive` |
| `recon`, `adaptive`, `execution`, `spider`, `chaos`, `silent` sections | ignored, with a warning |

Two behaviors to check after migrating:

- A 0.x `auth.type: bearer` with an empty `token` now means "no
  authentication" and prints a warning, instead of sending an empty header.
- Subdomain enumeration and port scanning (`recon`) are gone. 1.0 only talks
  to the target host and the hosts you allow; see
  [Scope and safety](../guides/scope-and-safety.md).

The full list of 1.0 keys is in the [configuration reference](../reference/configuration.md).

## Command-line changes

| 0.x | 1.0 |
| --- | --- |
| `scan --silent` | `scan --quiet` |
| `scan --provider X`, `-p X` | `scan --llm-provider X` |
| `scan --chaos`, `--chaos-level N` | `scan --fuzz`, `--fuzz-level N` |
| `scan --cors` | CORS checks run by default; turn them off with `scan.cors_checks: false` |
| `scan --resume` | removed |
| `validate-profiles --path DIR` | `profiles validate DIR` |
| `toys ...` | `profiles ...` |
| `diff --old A --new B` | `diff A B` |
| `preflight` | `doctor` |
| `interactive` | `scan --interactive` |
| `meow` | removed |

New in 1.0: `demo`, `serve`, `report`, `scans`, `profiles new`,
`--json-output` and `--min-confidence`. `scan --demo` and `--fail-on` keep
their names. See the
[CLI reference](../reference/cli.md).

## Toys become profiles

0.x "toys" in `toys/*.yaml` used a schema with `success_indicators` and no
detection logic of their own. 1.0 profiles (schema v2) name a `check` that
holds the detection logic, and carry CWE and OWASP mappings, remediation and
references. The built-in profiles now ship inside the package in
`chaos_kitten/profiles/builtin/`.

To port a custom toy:

1. Find the closest built-in check in the [rules reference](../reference/rules.md).
   If one fits, write a profile with that `check` and your payloads.
2. Otherwise use `check: generic` and turn the old success indicators into
   `matchers`. Keep `baseline_absent: true` (the default) so strings that
   appear in normal responses do not fire.
3. Mark payloads that change or delete data with `destructive: true`.

[Writing profiles](../guides/writing-profiles.md) has the full schema.

Several 0.x toys were merged into one profile (the two JWT toys, the IDOR and
BOLA toys) or have no 1.0 equivalent: cache poisoning, CSRF, weak crypto,
file upload bypass, workflow bypass and the gadget-chain deserialization
payloads. A `deserialization` profile remains, experimental and disabled by
default, and detects error signatures only. See the [roadmap](roadmap.md).

## Reports

- Report files have stable names: `chaos-kitten-report.html`, `.json`,
  `.sarif`, `.md`, `.junit.xml` and `.pdf`.
- The CLI writes them to `./chaos-kitten-reports` unless `-o`/`--output` says
  otherwise.
- The JSON report is the full scan result, with a different structure from
  0.x. See the [report JSON reference](../reference/report-json.md).
- Every finding now has a `confidence`, a stable `id` and a `rule_id`.

## LLM

In 0.x an LLM key was required. In 1.0:

- the core install has no LLM dependencies;
- `llm.provider: auto` (the default) uses whichever supported API key is set,
  if the `ai` extra is installed, and otherwise scans without an LLM;
- `--no-llm` or `llm.provider: none` forces an offline scan.

See [LLM assistant](../guides/llm-assistant.md).

## Python API

The 0.x modules (`chaos_kitten.brain`, `chaos_kitten.paws`,
`chaos_kitten.litterbox` and friends) are gone. 1.0 exposes `ScanEngine`,
`load_config`, `load_api_surface`, `diff_surfaces`, the reporting functions
and the Pydantic models. See [Architecture](../concepts/architecture.md) for
the package map.

## Requirements

- Python 3.10 or newer.
- The `browser` extra (Playwright) was removed; no 1.0 check needs a browser.
