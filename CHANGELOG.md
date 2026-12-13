# Changelog

All notable changes to Chaos Kitten are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(version strings follow PEP 440, e.g. `1.1.0rc1`). Release steps: [.github/RELEASING.md](.github/RELEASING.md).

## [1.0.0] - Unreleased

Chaos Kitten 1.0 is a ground-up rewrite. It is now a deterministic, offline-first
API security scanner (DAST) for developers and CI: safe by default, with an
optional AI assistant instead of a mandatory LLM agent. Pre-1.0 configuration
files keep working (they are migrated automatically, with a warning per key);
command-line flags and the Python API changed. See "Migrating from 0.x" below.

### Added

- **Scan engine** that works without any LLM and gives the same result for the same
  input: discovery → baseline → planning → active checks (passive checks run on every
  response) → optional fuzz, stateful and race phases. Every active check compares
  against a benign baseline response; a status code alone is never reported above
  `info`; every finding carries a confidence (`tentative`, `firm`, `certain`).
- **Inputs**: OpenAPI 2.0 / 3.0 / 3.1 (in-house `$ref` resolver; remote references only
  when explicitly allowed), Postman 2.1 collections (variables, environments, inherited
  auth) and GraphQL (SDL or introspection).
- **Active checks**: SQL injection (error-based, boolean-based; time-based only at
  `high` intensity), reflected and stored XSS, path traversal, command injection, SSTI,
  NoSQL injection, XXE, open redirect, SSRF (signature-based), missing authentication,
  broken object level authorization (BOLA, with a second identity), mass assignment,
  CORS misconfiguration, risky HTTP methods, missing rate limiting (`high` intensity)
  and JWT `alg=none` / unsigned-token acceptance, plus profile-defined matchers.
- **Passive checks**: security headers, verbose errors and stack traces, secrets in
  responses, sensitive data exposure, server/version banners and insecure cookies.
- **Findings** with request/response evidence, CWE and OWASP API Security Top 10 (2023)
  mapping, remediation, references, a reproducible `curl` command (credentials
  redacted) and a stable fingerprint id for de-duplication and diffing between scans.
- **Safety rails**: strict scope (target host plus an allow-list; cloud metadata
  addresses always blocked; credentials stripped on cross-origin redirects),
  non-destructive mode by default (no `DELETE`, no destructive payloads),
  per-host rate limiting that honours `Retry-After`, a request budget, a maximum
  duration, dry-run mode, excluded paths, a JSONL audit log of every request, and
  secret redaction in logs and reports.
- **Authentication**: named identities of type `bearer`, `basic`, `api_key` (header,
  query or cookie), `cookie`, `oauth2_client_credentials` and `login` (request-based
  login flow, with TOTP via `pip install 'chaos-kitten[mfa]'`).
- **Reports**: self-contained HTML (no CDN; dark and light themes; filters), JSON
  (the full `ScanResult`), Markdown, SARIF 2.1.0 for GitHub code scanning, JUnit XML,
  and PDF via `pip install 'chaos-kitten[pdf]'`. Files have stable names,
  `chaos-kitten-report.<ext>`, in `./chaos-kitten-reports` by default.
- **CLI** commands `scan`, `init`, `profiles list|show|validate|new`, `report`, `diff`,
  `doctor`, `serve`, `scans list|show|delete`, `demo` and `version`; documented exit
  codes (0 ok, 1 findings at or above `--fail-on`, 2 usage/config/spec/auth error,
  3 incomplete scan, 130 interrupted); `--json-output` for a machine-readable summary;
  GitHub Actions annotations and job summary when running in Actions.
- **Local web dashboard** (`chaos-kitten serve`, FastAPI + React): start scans, follow
  progress live, explore findings and download reports. Binds to `127.0.0.1` by
  default; binding any other address requires an access token.
- **GitHub Action** `Last-Neuron/chaos-kitten@v1` with SARIF upload, report artifact,
  job summary and step outputs (see `examples/ci/`).
- **Container image** `ghcr.io/last-neuron/chaos-kitten` (multi-arch, non-root uid
  10001, health check) and a `docker-compose.yaml` with the demo lab.
- **Vulnerable Kitten Lab** (`examples/demo_api/`): an intentionally vulnerable API with
  machine-readable expected findings, used as the end-to-end benchmark in CI.
- **Optional AI assistant** (`pip install 'chaos-kitten[ai]'`; Anthropic, OpenAI or a
  local Ollama model): focuses a scan on a natural-language goal, suggests extra
  validated, non-destructive payloads and triages findings. It can lower confidence
  but never raises a detector's severity, and it has a hard per-scan call budget.
- JSON Schema for the configuration file (`schemas/chaos-kitten.schema.json`) and an
  annotated example (`examples/chaos-kitten.example.yaml`); the package ships type
  information (`py.typed`).

### Changed

- **Breaking -- configuration schema version 1** (`version: 1`) with the sections
  `target`, `auth`, `executor`, `safety`, `scan`, `llm` and `reporting`; unknown keys
  are rejected. Legacy keys are migrated automatically, with a warning:
  `target.openapi_spec` → `target.spec`; `target.auth` / single top-level `auth` →
  `auth.identities.default`; `agent.*` → `llm.*`; `executor.concurrent_requests` →
  `executor.max_concurrency`; a numeric `executor.timeout` → `executor.timeout.{read,total}`;
  `reporting.format` → `reporting.formats`; `reporting.output_path` →
  `reporting.output_dir`; `toys.enabled` / `toys.disabled` → `scan.profiles` /
  `scan.exclude_profiles`; `state_machine.enabled` → `scan.stateful`;
  `execution.interactive` → `scan.interactive`. The `recon`, `adaptive`, `spider`,
  `chaos` and `silent` sections are ignored.
- **Breaking -- CLI flags**: `--silent` → `--quiet`; `--provider` / `-p` →
  `--llm-provider`; `--chaos` / `--chaos-level` → `--fuzz` / `--fuzz-level`;
  `validate-profiles` → `profiles validate`; `toys …` → `profiles …`.
- **Breaking -- attack "toys" became attack profiles (schema v2)**, shipped inside the
  package (`chaos_kitten/profiles/builtin/`) with a `check`, matchers, CWE/OWASP
  mapping, remediation and references. Load your own with `scan.profile_dirs`.
- **Breaking -- AI is optional**: the core install has no LLM dependencies. Install
  `chaos-kitten[ai]` and set `llm.provider` (or keep `auto`, which uses whichever API
  key is present); `--no-llm` / `provider: none` forces a fully offline scan.
- **Breaking -- report files** have stable names (`chaos-kitten-report.<ext>`) and the
  CLI writes them to `./chaos-kitten-reports` unless `--output` says otherwise.
- Requires Python 3.10 or newer (tested on 3.10 to 3.13).

### Removed

- The LangChain / LangGraph agent and the `langchain*`, `langgraph`, `prance`,
  `openapi-spec-validator`, `requests` and `jsonschema` runtime dependencies.
- The `browser` extra (Playwright); no 1.0 check needs a browser.
- The remote toys registry (`CHAOS_KITTEN_REGISTRY_URL`) and checkpoint/resume
  (`--resume`).
- The old composite action under `.github/actions/chaos-kitten/` (use the root action,
  `Last-Neuron/chaos-kitten@v1`).

### Security

- The GitHub Action passes every input through environment variables (no script
  injection), installs Chaos Kitten from its own ref into an isolated virtualenv and
  masks the target token.
- The container image runs as a fixed non-root user; the compose demo lab is
  published on `127.0.0.1` only, with Flask debug mode off.
- Reports escape all attacker-controlled content (Jinja2 autoescaping) and redact
  credentials in evidence and `curl` commands.

### Migrating from 0.x

1. Run `chaos-kitten scan -c chaos-kitten.yaml --dry-run` with your existing config and
   apply the migration warnings it prints (or start fresh from
   `examples/chaos-kitten.example.yaml`).
2. Replace renamed flags in scripts and CI (`--silent`, `--provider`, `--chaos`).
3. Move custom toys to a profile directory (schema v2) and point `scan.profile_dirs` at it;
   validate them with `chaos-kitten profiles validate <dir>`.
4. Install `chaos-kitten[ai]` if you want the AI assistant.
5. In GitHub Actions, switch to `uses: Last-Neuron/chaos-kitten@v1` and read report paths
   from the action outputs instead of hard-coded `reports/results.*` files.

## [0.1.0]

Pre-1.0 development versions (LLM-driven agent built on LangChain/LangGraph). Never
published to PyPI.

[1.0.0]: https://github.com/Last-Neuron/chaos-kitten/releases/tag/v1.0.0
