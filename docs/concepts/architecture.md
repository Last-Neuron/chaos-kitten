---
title: Architecture
description: How a scan flows from a spec to a report, the packages involved, and the event bus and run store that the CLI and dashboard share.
order: 1
---

# Architecture

Chaos Kitten is a Python package with three front ends (the CLI, the local
dashboard server and the GitHub Action) over one scan engine. A scan is a
fixed pipeline: read the spec, plan attack cases, send them through a single
HTTP choke point, judge the responses, and write reports.

```mermaid
flowchart LR
    spec["Spec<br/>OpenAPI, Postman, GraphQL"] --> ingest
    config["chaos-kitten.yaml<br/>+ env + flags"] --> engine
    subgraph engine["engine: ScanEngine"]
        direction LR
        discovery --> baseline --> planning --> active --> optional["fuzz / stateful / race"] --> triage
    end
    ingest["ingest<br/>ApiSurface"] --> discovery
    profiles["profiles<br/>YAML"] --> planning
    planning -. "planner" .-> cases["AttackCases"]
    active --> detection["detection<br/>active + passive checks"]
    baseline --> http
    detection --> http["http<br/>HttpExecutor"]
    http --> target(("Target API"))
    llm["llm (optional)"] -. "focus, payloads, triage" .-> engine
    engine --> events["EventBus"]
    engine --> store["RunStore<br/>scan directory"]
    events --> cli["CLI progress"]
    events --> server["Dashboard (SSE)"]
    store --> reporting["reporting<br/>HTML, JSON, SARIF, JUnit, Markdown, PDF"]
```

## The pipeline

**Ingest** (`chaos_kitten/ingest`) loads OpenAPI 2.0/3.0/3.1, Postman 2.x or
GraphQL (SDL or introspection) and normalizes it into an `ApiSurface`: a list
of `Endpoint` objects with parameters, request bodies, effective security
requirements and security schemes. Specs are treated as hostile input: size
caps, YAML alias-bomb protection, `$ref` files confined to the spec
directory, and no network access except through the executor.

**Discovery** (engine phase) picks the surface: the configured spec,
GraphQL introspection when `target.graphql_endpoint` is set, or, with no spec,
a probe of well-known spec paths such as `/openapi.json`. It then applies
`scan.include_endpoints` and `scan.exclude_endpoints`.

**Baseline** sends one benign request per endpoint with the default identity.
Every active check compares its attack responses with this baseline. The phase
fails the scan early if every baseline request fails at the transport level,
and warns if every secured endpoint rejects the configured credentials.

**Planning** (`chaos_kitten/planning`) builds a valid benign request for each
endpoint, enumerates its injection points (path, query, header and cookie
parameters, JSON body leaves as JSON pointers, form fields, GraphQL variables,
XML elements) and pairs them with every enabled profile whose `targets`
match. The result is an ordered list of `AttackCase` objects, one per check ×
endpoint × injection point × profile. The plan is deterministic: same spec,
same config, same plan. Destructive-looking endpoints and excluded paths are
skipped with a reason that ends up in the coverage table. With an LLM and
`scan.goal`, endpoints relevant to the goal move to the front; none are
removed.

**Active** runs the cases with bounded concurrency and a per-case timeout.
Each case runs its check from `chaos_kitten/detection`. Passive checks
inspect every response the scan receives, including baselines. The phase
stops scheduling work when the scan is cancelled or the budget or time limit
runs out.

**Optional phases** (`scan.fuzz`, `scan.stateful`, `scan.race`) run after the
active phase. See [Advanced modes](../guides/advanced-modes.md).

**Triage** (only with an LLM) lets the assistant review findings, most severe
first, within `llm.max_calls`. It may rewrite descriptions and lower severity
or confidence; the engine rejects any attempt to raise either or to change
what a finding is about.

**Finalize** de-duplicates findings, drops those below
`reporting.min_confidence`, attaches curl reproductions, computes coverage and
statistics, and sets the final status:

| Status | Meaning |
| --- | --- |
| `completed` | Every phase ran. |
| `incomplete` | The request budget or time limit ran out, or an optional phase failed. The reasons are in `errors`. |
| `failed` | The scan could not run: bad spec, rejected login, unreachable target, nothing to test. |
| `cancelled` | Stopped by the user. The partial result is saved. |

## The HTTP choke point

Every request, including spec downloads and GraphQL introspection, goes
through `HttpExecutor` (`chaos_kitten/http`). For each request it:

1. builds the URL and body, keeping payload bytes exactly as planned;
2. checks scope and safety rules and the time budget (a blocked request is
   recorded, never sent);
3. waits for a concurrency slot and a rate-limit token, and charges the
   request budget;
4. attaches the identity's credentials, sends with a deadline, and reads at
   most `executor.max_response_bytes` (checks see the whole response; a
   finding's evidence stores at most 256 KiB of each body: the head plus
   windows around the payload and the matched text, with each cut marked
   `… [N characters not stored] …`, `body_truncated` set and `body_size`
   keeping the full size);
5. follows redirects itself when asked (each hop is scope-checked, and
   credentials are stripped on cross-origin hops), retries according to the
   retry policy (429 and 503 pause the whole host), and re-authenticates once
   on 401 for login and OAuth2 identities;
6. returns an `Exchange` (redacted request record, response, error kind,
   timings) and writes an audit entry.

`send` never raises for network, scope, safety or budget problems; they are
reported on the exchange. Checks never open their own HTTP clients, so no
code path can bypass scope, rate limits or the audit log.

## Events and storage

`EventBus` (`chaos_kitten/engine/events.py`) carries typed progress events:
`scan.started`, `phase.started`, `phase.progress`, `phase.finished`,
`finding`, `log` and `scan.finished`. Each event has a sequence number. The
CLI subscribes to draw progress; the dashboard server streams the bus over
Server-Sent Events and uses the sequence numbers to resume after a
reconnect. Slow consumers get their own bounded queue; when it is full, only
`phase.progress` and `log` events are dropped, never findings or lifecycle
events.

`RunStore` (`chaos_kitten/engine/store.py`) keeps one directory per scan
under the data directory (`CHAOS_KITTEN_HOME`, or the platform's user data
directory such as `~/.local/share/chaos-kitten`):

```text
scans/<scan id>/
  scan.json        the ScanResult, rewritten at every phase boundary
  summary.json     a small summary, so listing scans stays cheap
  events.jsonl     every event, one per line
  findings.jsonl   findings as they are found
  audit.jsonl      every request sent or blocked
  config.json      the scan configuration, secrets redacted
  reports/         rendered reports
```

Writes are atomic replaces or single-line appends, so a crash leaves readable
files; a scan whose process died while running loads as `incomplete`, with
every finding of `findings.jsonl`, including those found after the last
checkpoint. A running scan refreshes its `.owner.json` every 30 seconds. Its
process counts as dead when that heartbeat is more than 10 minutes old, or
when it ran on this machine and its pid is gone or now belongs to another
process (a restarted container).
Directories are created `0700` and files `0600`, because they contain
vulnerability evidence. The CLI and the dashboard read the same store, so
scans started from either show up in both.

## Package map

| Package | Responsibility |
| --- | --- |
| `chaos_kitten/models` | Pydantic models shared by everything: surface, requests and exchanges, attack cases, findings, scan results, profiles. |
| `chaos_kitten/config` | The `chaos-kitten.yaml` schema, loading, `${VAR}` expansion, precedence, migration of 0.x keys. |
| `chaos_kitten/ingest` | Spec parsing into an `ApiSurface`, `$ref` resolution, example values, spec diff. |
| `chaos_kitten/planning` | Benign request building, injection points, payload placement, the attack planner. |
| `chaos_kitten/http` | `HttpExecutor`: scope, safety, rate limits, retries, authentication, redaction, audit. |
| `chaos_kitten/profiles` | Profile loader and the built-in YAML profiles and wordlists. |
| `chaos_kitten/detection` | Active checks, passive checks, matchers, signatures, the check registry. |
| `chaos_kitten/engine` | `ScanEngine`, phases, `EventBus`, `RunStore`, finding de-duplication, data paths. |
| `chaos_kitten/llm` | The optional assistant (Anthropic, OpenAI, Ollama). Never imported unless enabled. |
| `chaos_kitten/reporting` | HTML, JSON, Markdown, SARIF 2.1.0, JUnit XML and PDF renderers, curl PoCs. |
| `chaos_kitten/cli` | The `chaos-kitten` command. |
| `chaos_kitten/server` | The local dashboard: a FastAPI app serving the REST API, SSE and the built React app. |
| `chaos_kitten/demo` | The bundled lab spec and settings behind `chaos-kitten demo` and `scan --demo`. |
| `dashboard/` | The React source of the dashboard, built into `chaos_kitten/server/static`. |
| `examples/demo_api` | The intentionally vulnerable lab used for demos and the end-to-end benchmark. |

## Design rules

- **Deterministic without an LLM.** The plan, the checks and the reports do
  not depend on a model. The assistant can reorder, add validated
  non-destructive payloads and soften findings, nothing else.
- **One way out.** All traffic goes through `HttpExecutor`.
- **Baseline first.** A signal that is also in the benign baseline is not a
  finding. See [Detection model](detection-model.md).
- **Hostile input everywhere.** Specs, responses and payloads are data:
  bounded parsing, no `eval`, autoescaped HTML reports with a strict CSP, and
  shell-quoted PoCs. The dashboard's CSP allows exactly one inline script
  hash: the HTML report's own script, so a report opened from the dashboard
  keeps its theme toggle and filters.
- **Safe defaults.** Scope limited to the target host, non-destructive mode,
  rate limits and a request budget are on unless you change them. See
  [Scope and safety](../guides/scope-and-safety.md).
