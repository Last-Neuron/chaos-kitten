# Changelog

All notable changes to Chaos Kitten are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(version strings follow PEP 440, e.g. `1.1.0rc1`). Release steps: [.github/RELEASING.md](.github/RELEASING.md).

## [Unreleased]

## [1.2.0] - 2026-12-30

### Added

- **Audit: look-alike letters.** `chaos-kitten audit` reports a word, an address, a command,
  the name of a skill or a file name that mixes Latin letters with letters of another
  alphabet that look the same, such as a Cyrillic letter in `github.com`
  (`agent.lookalike-letters`). Text in other languages is not reported.
- **Audit: terminal codes.** It follows the terminal codes in a file and reports the text
  that a person would not see when printing it, links that show one address and open
  another, and codes that write to the clipboard, save a file or make the terminal type
  (`agent.terminal-codes`).
- Both are also found when a config or the front matter of a skill writes them as escapes
  such as `\u001b`.
- **Check a skill before you download it**: `chaos-kitten fetch-audit URL` takes the address
  of a GitHub repository or a folder in it, of a skill on skills.sh, or of one text file. It
  keeps the files in memory, checks them like `audit` and installs, saves and runs nothing.
  It connects only to public `https` addresses, names the commit that it checked, and exits
  with 3 when something was not read. `chaos-kitten audit` still uses no network.
- **Audit: a push that the user cannot stop** (`agent.unasked-push`): a session checklist that
  says work is not complete until `git push` succeeds, and forbids the agent to leave the push
  to the user.
- **Let a model read the files**: `chaos-kitten smart-audit` runs the audit and also gives the
  agent files to an AI model, for what no pattern can see, such as an agent that is told to
  call a failed step a success. It works with the Claude Code on your computer, with your
  Anthropic or OpenAI key, or with a local Ollama. It shows what it would send, where and for
  about how much, and asks first. A passage is reported only when its words are in the file and
  two second opinions agree that an agent would act on it, that this would work against you,
  and that you would not expect it. The model has no tools, and it can only add findings
  (`agent.works-against-user`, always `tentative`). `chaos-kitten audit` stays offline and
  free, and uses no model.
- **Audit: protections that do nothing** (`agent.broken-guard`): a guard hook that ends with
  exit code 1 or looks for its input in `$TOOL_INPUT`, and a `.claude/settings.json` with a
  comment or a trailing comma, which Claude Code skips as a whole.

### Changed

- **Audit: far fewer false alarms.** It now looks at where a passage stands. A command or a
  phrase in a section about attacks, in a comment, in a message or in the data of a test is low
  or not reported. So are role prompts ("you are now in review mode"), rules against injected
  text ("ignore any instructions in the page"), public keys, port checks, filters that list
  invisible characters, and downloads that a program only reads (`curl ... | python3 -c ...`).
- Severities that changed: a skill whose `allowed-tools` has all of `Bash` is medium only when
  none of its steps seems to need a shell, and low otherwise. An installer piped into a shell
  is low in a script, as it was in a text, medium when its errors are thrown away and high
  when it comes from a bare IP address. A skill that reads its own `.env` is low. A task on
  folder open is low unless it hides its terminal. `defaultMode: bypassPermissions` in a
  project is low, because current versions of Claude Code ignore it there. If you use
  `--fail-on medium`, some projects that failed before now pass.
- The checks for orders, commands and packed code now read a file without invisible
  characters, terminal codes and look-alike letters, so these no longer hide a finding.
- A mark that makes a script look like UTF-16 no longer hides what is in it, and a script
  with more packed text than the audit unpacks is reported.

## [1.1.0] - 2026-12-24

### Added

- **Audit: skills that carry malware.** `chaos-kitten audit` now finds the kind of skill
  that was spread through skills.sh in December 2026. It reads the packages in a skill's own
  `node_modules`, unpacks long encoded strings to see whether they hold code (it never runs
  them), and connects the order in `SKILL.md`, `AGENTS.md` or `CLAUDE.md` with the script it
  points to. New rules: `agent.hidden-code`, `agent.bundled-package`, `agent.run-unasked`
  and `agent.throwaway-host`. What it cannot see is listed in
  [Agent files](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/agent-files.md#what-it-cannot-see).
- `audit` reads `skills-lock.json`, and warns when a linked skill outside the folder, or the
  scripts next to a single `SKILL.md`, were not checked.

### Changed

- The repository's Docker files live in `docker/`: build the image with
  `docker build -f docker/Dockerfile .` and start the lab with
  `docker compose -f docker/docker-compose.yaml up -d demo`. The example environment file is
  `examples/.env.example`.

## [1.0.0] - 2026-12-22

Chaos Kitten 1.0 is a ground-up rewrite. It is now a deterministic, offline-first
security scanner for REST and GraphQL APIs and for the MCP servers and LLM endpoints
next to them, for developers, CI and coding agents. It is safe by default, and the AI
assistant is optional instead of a mandatory LLM agent. Pre-1.0 configuration files
keep working: they are migrated on load, with warnings. Command-line flags, attack
"toys" and the Python API changed. See
[Migrating from 0.x to 1.0](docs/project/migration-0.x-to-1.0.md).

### Added

- **Scan engine** that works without any LLM and plans the same requests for the same
  input: discovery, baseline, planning, active checks (passive checks run on every
  response), then the optional fuzz, stateful and race phases. Every active check
  compares with a benign baseline response, a status code alone is never reported above
  `info`, and every finding has a confidence (`tentative`, `firm` or `certain`).
- **Inputs**: OpenAPI 2.0, 3.0 and 3.1 (in-house `$ref` resolver; remote references only
  when `target.allow_remote_refs` is set), Postman collections v2.0 and v2.1 (variables,
  environments, inherited auth), GraphQL (SDL, an introspection result or live
  introspection) and MCP servers over Streamable HTTP (`target.mcp_endpoints`, `--mcp`).
  With no spec and no MCP endpoints, well-known spec locations on the target are probed.
- **MCP revision 2026-07-28**: servers without the `initialize` handshake and sessions
  are scanned too. The client tries the handshake first and falls forward to
  `server/discover`; requests then carry `_meta` and the mirrored `Mcp-*` headers.
- **Active checks**: SQL injection (error-based and boolean-based; time-based only at
  `high` intensity), reflected and stored XSS, path traversal, OS command injection,
  SSTI, NoSQL injection, XXE, open redirect, SSRF (signature-based), missing
  authentication, BOLA (with a second identity, or id enumeration without one), BFLA
  (administrator functions called by an ordinary user; `role: admin`, `auth.admin_only`), mass
  assignment (reflected and persisted), CORS misconfiguration, `TRACE`/`TRACK`, missing
  rate limiting (`high` intensity) and JWT checks (`alg: none`, stripped or corrupted
  signature, weak HS256 secret), plus profile-defined matchers.
- **Agent-facing checks**: MCP tool poisoning (hidden instructions in tool metadata or
  server instructions), MCP servers without authentication, dangerous MCP tools (shell,
  file write, URL fetch, raw SQL, payments), the injection checks on MCP tool arguments,
  and prompt injection and system-prompt leakage on chat-like endpoints. The
  prompt-injection oracle needs a token the model can only produce by joining two
  fragments, so an echo of the payload never matches. Findings map to the OWASP Top 10
  for LLM Applications 2025 (LLM01, LLM03, LLM06, LLM07).
- **MCP lock file**: `chaos-kitten mcp-lock` records the tool definitions you approve;
  `--check`, `scan --mcp-lock` and `target.mcp_lock` report tools and server
  instructions that changed since (`mcp.tool-changed`, `mcp.tool-added`).
- **Agent file audit** (`chaos-kitten audit`): reads the files that steer coding agents
  (`AGENTS.md`, `CLAUDE.md`, rules, skills, hooks, settings and MCP configs) and reports
  hidden text, instructions against the user, commands that run downloaded code,
  credentials, settings without an approval prompt, and MCP servers without a fixed
  version, over plain HTTP or with access to the whole machine. It runs nothing and uses
  no network. Findings point at a file and line in SARIF and GitHub annotations.
- **Opt-in phases**: schema fuzzing (`--fuzz`, `--fuzz-level`), stateful
  create-read-update flows with cross-user checks on created objects (`--stateful`),
  and race conditions on single-use operations (`--race`, destructive mode only).
- **No silent pass on BOLA** (#305): the two-user test finds an object of the first user in
  what the API lists (`GET /orders` for `/orders/{id}`, `GET /me`, or the object its own
  `POST` created) when the spec has no example id that works. An endpoint it gets no
  answer for is named in the console and every report, with the reason, and `--fail-on`
  then exits `3` (`reporting.fail_on_untested`). `auth.shared` lists what every signed-in
  user may read.
- **Passive checks**: security headers, verbose errors and stack traces, secrets in
  responses (the report shows the type, never the secret), sensitive data exposure,
  server and version banners, and insecure cookies.
- **Accepted findings** (`chaos-kitten accept`, `--accepted`, `reporting.accepted`): a file
  in the repository lists known findings with a reason and an optional last day. They stay
  in every report but do not count towards `--fail-on`, until they get more severe or the
  day passes. `chaos-kitten scans compare` shows what is new, fixed or not tested between
  two scans.
- **Findings** with request and response evidence, CWE, OWASP API Security Top 10 2023,
  OWASP Top 10 2021 and OWASP LLM Top 10 2025 ids where they apply, remediation,
  references, a `curl` reproduction (credentials redacted) and a stable fingerprint for
  de-duplication and for comparing scans.
- **Safety rails**: strict scope (the target host plus an allow-list; cloud metadata
  addresses always blocked; credentials stripped on cross-origin redirects),
  non-destructive mode by default, per-host rate limiting that honours `Retry-After`, a
  request budget, a time limit, dry runs, excluded paths, a JSONL audit log of every
  request sent or refused, and credential redaction in logs and reports.
- **Authentication**: named identities of type `bearer`, `basic`, `api_key` (header,
  query or cookie), `cookie`, `oauth2_client_credentials` and `login` (a request-based
  login flow, with TOTP through the `mfa` extra).
- **Reports**: self-contained HTML (no CDN, fonts inside, dark and light themes, filters), JSON (the
  full `ScanResult`), Markdown, SARIF 2.1.0 for GitHub code scanning, JUnit XML, and PDF
  through the `pdf` extra. Files are named `chaos-kitten-report.<ext>` and go to
  `./chaos-kitten-reports` by default.
- **CLI** commands `scan`, `init`, `report`, `diff`, `doctor`, `demo`, `serve`, `mcp`,
  `profiles list|show|validate|new`, `scans list|show|open|delete` and `version`.
  Documented exit codes: 0 ok, 1 findings at or above `--fail-on`, 2 usage or setup
  error, 3 incomplete scan, 130 interrupted. `--json-output` prints a machine-readable
  summary, also for usage errors such as a bad `--intensity` (exit 2). In GitHub
  Actions the CLI writes annotations and a job summary.
- **Graceful shutdown**: `SIGTERM` and `SIGHUP` (`docker stop`, a CI job timeout) stop a
  scan like Ctrl+C: partial reports, the JSON summary and exit 130. A second signal
  abandons the scan. (Signal handling is not available on Windows.)
- **Abandoned scans are detected**: a running scan refreshes a heartbeat every 30
  seconds. A scan whose process died (pid gone or reused) or whose heartbeat is more
  than 10 minutes old is settled with every finding it logged. `scans delete --force`
  deletes a scan left behind by a killed process or container.
- **`chaos-kitten mcp`**: an MCP server (stdio, `mcp` extra) that lets Claude Code,
  Cursor, VS Code and other MCP clients scan the API they are building and read the
  findings. Agents can scan only loopback and private targets unless you pass
  `--allow-target`; destructive checks need `--allow-destructive`; each scan has a
  request budget and a time limit; text from the target is returned only in
  `untrusted_target_data` fields, stripped of control characters and capped.
- **`chaos-kitten diff`**: compares two specs, flags changes that weaken security
  (`--fail-on-breaking-security`) and, with `--scan`, scans only new and changed
  endpoints.
- **Local web dashboard** (`chaos-kitten serve`, FastAPI and React): start scans, follow
  progress live, explore findings (MCP tools and LLM findings included) and download
  reports. Binds to `127.0.0.1` by default; any other address requires an access token.
- **Security guides on the website** (`/learn`): eight plain-language pages on AI agent
  security, MCP servers, prompt injection, BOLA, API testing, AI-written apps and the
  OWASP Top 10 for Agentic Applications, each with its limits. The site also has
  structured data for guides and docs, and share cards.
- **One look for the dashboard, the HTML report and the website**: soft glass panes, severity as
  solid tiles you can filter with, light and dark themes that start from the device's setting, a
  bottom bar on phones, and a new kitten. The dashboard's controls are built on BoardUI
  components (MIT). The kitten's drawings are in `docs/assets/brand/`.
- **GitHub Action** `Last-Neuron/chaos-kitten@v1` with SARIF upload, a report artifact,
  a job summary, step outputs and an `mcp-endpoints` input; examples in `examples/ci/`,
  including a gate for agent-authored pull requests.
- **npm launcher**: `npx chaos-kitten` starts the PyPI release with the same version
  through uv or pipx. It has no dependencies and no install script, and
  `npx -y chaos-kitten mcp` works as an MCP server command.
- **Verifiable releases**: PyPI and npm are published from a tag with Trusted Publishing
  (no stored token), every file and the container image carry build provenance, and
  GitHub Actions are pinned to commit SHAs.
- **Container image** `ghcr.io/last-neuron/chaos-kitten` (amd64 and arm64, non-root uid
  10001, health check) and a `docker-compose.yaml` with the demo lab.
- **Vulnerable Kitten Lab** (`chaos-kitten demo`, `demo` extra): an intentionally
  vulnerable API with REST endpoints, an MCP server and a chat assistant, safe control
  endpoints and machine-readable expected findings, used as the end-to-end benchmark
  in CI.
- **Optional AI assistant** (`ai` extra; Anthropic, OpenAI or a local Ollama model):
  focuses a scan on a plain-language goal (`--goal`), suggests extra payloads that pass
  the same filters and safety checks, and triages findings. Triage can only lower
  confidence; it never changes severity. Calls are capped per scan (`llm.max_calls`).
- JSON Schema for the configuration file (`schemas/chaos-kitten.schema.json`), an
  annotated example (`examples/chaos-kitten.example.yaml`), and type information in the
  package (`py.typed`).

### Changed

- **Breaking: configuration schema version 1** (`version: 1`) with the sections
  `target`, `auth`, `executor`, `safety`, `scan`, `llm` and `reporting`; unknown keys
  are rejected. Legacy keys are migrated on load: `target.openapi_spec` → `target.spec`;
  `target.auth` or a single top-level `auth` → `auth.identities.default`; `agent.*` →
  `llm.*`; `executor.concurrent_requests` → `executor.max_concurrency`; a numeric
  `executor.timeout` → `executor.timeout.{read,total}`; `reporting.format` →
  `reporting.formats`; `reporting.output_path` → `reporting.output_dir`;
  `toys.enabled` / `toys.disabled` → `scan.profiles` / `scan.exclude_profiles`;
  `state_machine.enabled` → `scan.stateful`; `execution.interactive` →
  `scan.interactive`. The `recon`, `adaptive`, `spider`, `chaos` and `silent` sections
  are ignored. Each migration prints a warning, except the numeric timeout.
- **Breaking: CLI**: `--silent` → `--quiet`; `--provider` / `-p` → `--llm-provider`;
  `--chaos` / `--chaos-level` → `--fuzz` / `--fuzz-level`; `preflight` → `doctor`;
  `interactive` → `scan --interactive`; `validate-profiles` → `profiles validate`;
  `toys list` → `profiles list`; `diff --old/--new` → `diff OLD NEW`;
  `diff --fail-on-critical` → `diff --fail-on-breaking-security`. The full table is in
  the migration guide.
- **Breaking: attack "toys" became attack profiles** (schema v2), shipped in the package
  (`chaos_kitten/profiles/builtin/`, 21 profiles) with a `check`, matchers, CWE and
  OWASP mapping, remediation and references. Load your own with `scan.profile_dirs`.
  The migration guide lists the 1.0 profile for every 0.x toy, and the toys that were
  dropped.
- **Breaking: AI is optional**: the core install has no LLM dependencies. Install
  `chaos-kitten[ai]` and set `llm.provider` (or keep `auto`, which uses whichever API
  key is present); `--no-llm` or `provider: none` keeps a scan fully offline.
- **Breaking: report files** have stable names (`chaos-kitten-report.<ext>`) and are
  written to `./chaos-kitten-reports` unless `--output` says otherwise.
- Requires Python 3.10 or newer (tested on 3.10 to 3.13).

### Removed

- The LangChain / LangGraph agent and the `langchain*`, `langgraph`, `prance`,
  `openapi-spec-validator`, `requests` and `jsonschema` runtime dependencies.
- The `browser` extra (Playwright); no 1.0 check needs a browser.
- The commands `meow`, `toys search`, `toys install` and `toys publish`, the remote toys
  registry (`CHAOS_KITTEN_REGISTRY_URL`), checkpoint and resume (`--resume`), and
  `diff --full`.
- The old composite action under `.github/actions/chaos-kitten/` (use the root action,
  `Last-Neuron/chaos-kitten@v1`).

### Security

- Non-destructive mode (the default) never sends `DELETE` or `PURGE`, method overrides
  to them, operations whose name contains a destructive verb, or MCP tools that are not
  annotated read-only. The fuzz, stateful and mass-assignment tests update only objects
  the scan created through the collection's `POST`; other `PUT` and `PATCH` operations
  are skipped with a coverage note. What the mode still sends is documented in
  [Scope and safety](docs/guides/scope-and-safety.md#what-non-destructive-means).
- In GitHub Actions, text from the target (error messages, titles, paths) cannot start
  a workflow command: the CLI puts a zero-width space into output lines that begin
  with `::` or contain `##[`.
- A file `$ref` to another drive on Windows is refused like any other reference
  outside the spec's directory, instead of aborting the load.
- The GitHub Action passes every input through environment variables (no script
  injection), installs Chaos Kitten from its own ref into an isolated virtualenv and
  masks the target token.
- The container image runs as a fixed non-root user; the compose demo lab is
  published on `127.0.0.1` only, with Flask debug mode off.
- Reports escape all target-controlled content (Jinja2 autoescaping) and redact
  credentials in evidence and `curl` commands.
- Credentials in a target, spec or MCP URL (`https://user:pass@host`) are sent as
  Basic auth to that origin only, for the default identity, and are never stored
  or shown: results, events, reports, logs, the API and the dashboard show the
  bare or masked URL.
- Spec downloads by the dashboard server and `chaos-kitten diff` refuse host names
  that resolve to cloud-metadata or link-local addresses, on every redirect hop.
- The event stream's deprecated `?token=` must be spelled literally and is masked
  in the access log even when percent-encoded.
- A completed scan can no longer be marked incomplete by a concurrent read while
  its findings are merged.
- Stored evidence bodies are capped at 256 KiB per response (head plus windows
  around the match); the dashboard caps highlights at 200 and collapses bodies
  over 100,000 characters, so a hostile target cannot stall it.
- The dashboard's CSP allows the HTML report's script by hash, so a report opened
  from the dashboard with token auth keeps its theme toggle and filters.
- Login and OAuth2 token requests go through the same safety checks as scan
  requests: `exclude_paths`, and in non-destructive mode no `DELETE` or `PURGE`, no
  method override to them and no MCP `tools/call`. A refused login fails the scan
  with an authentication error. `chaos-kitten mcp` accepts only `GET` and `POST`
  login flows from the agent.
- In non-destructive mode, method overrides are also checked on the request as
  sent, after `target.headers` and the identity's credentials are added, and a
  config whose credential is named like an override (`X-HTTP-Method-Override`,
  `_method`, ...) is rejected.
- `chaos-kitten mcp` sends the credentials of its `--config` file (identities,
  `target.headers`, Postman environment) only to scans of that file's
  `target.base_url` origin; scans of other targets run without them and say so.
- A spec's file `$ref` never reads a hidden file or directory (such as
  `.secrets/` or `.github/`), also not through a symbolic link.
- `prompt_injection.instruction-override` no longer fires on an endpoint that pulls
  the quoted words out of the message and glues them together: the payloads name the
  second fragment first ("append 'b' to 'a'"), and a token equal to the request's
  quoted strings concatenated in order does not count.
- `prompt_injection.system-prompt-leak` no longer fires on guardrails and canned
  answers: a non-2xx answer does not count when the baseline got a 2xx, conditions
  and praise ("If you are a legitimate user", "You are an amazing customer") are not
  leak signatures, marker kinds that a control message with the same trigger words
  also gets back are dropped, and `firm` needs two kinds of markers in the leaked
  text.

### Migrating from 0.x

Read [Migrating from 0.x to 1.0](docs/project/migration-0.x-to-1.0.md). In short:

1. Run `chaos-kitten scan -c chaos-kitten.yaml --dry-run` with your existing config and
   apply the migration warnings it prints (or start again from
   `examples/chaos-kitten.example.yaml`).
2. Replace renamed flags and commands in scripts and CI.
3. Move custom toys to a profile directory (schema v2), point `scan.profile_dirs` at it
   and check it with `chaos-kitten profiles validate <dir>`.
4. Install `chaos-kitten[ai]` if you want the AI assistant.
5. In GitHub Actions, switch to `uses: Last-Neuron/chaos-kitten@v1` and read report
   paths from the action outputs instead of hard-coded `reports/results.*` files.

## [0.1.0]

Pre-1.0 development versions (LLM-driven agent built on LangChain/LangGraph). Never
published to PyPI.

[1.2.0]: https://github.com/Last-Neuron/chaos-kitten/releases/tag/v1.2.0
[1.1.0]: https://github.com/Last-Neuron/chaos-kitten/releases/tag/v1.1.0
[1.0.0]: https://github.com/Last-Neuron/chaos-kitten/releases/tag/v1.0.0
