<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/brand/banner-dark.png">
    <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/brand/banner-light.png" width="860" alt="Chaos Kitten: API security testing that knocks things over before attackers do. An orange kitten pushes a vase off a panel of scan results.">
  </picture>
</p>

<h1 align="center">Chaos Kitten</h1>

<p align="center">
  <strong>An open-source security scanner for APIs, MCP servers and LLM endpoints.</strong><br>
  It finds broken authorization, injection, misconfigurations and leaks in REST and GraphQL APIs,
  and tests the MCP servers and chat endpoints you expose to AI agents.<br>
  Evidence for every finding. Safe by default. No account or cloud service; AI optional.
</p>

<p align="center">
  <a href="https://github.com/Last-Neuron/chaos-kitten/actions/workflows/ci.yml"><img src="https://github.com/Last-Neuron/chaos-kitten/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://pypi.org/project/chaos-kitten/"><img src="https://img.shields.io/pypi/v/chaos-kitten" alt="PyPI version"></a>
  <a href="https://pypi.org/project/chaos-kitten/"><img src="https://img.shields.io/pypi/pyversions/chaos-kitten" alt="Python versions"></a>
  <a href="https://github.com/Last-Neuron/chaos-kitten/pkgs/container/chaos-kitten"><img src="https://img.shields.io/badge/image-ghcr.io%2Flast--neuron%2Fchaos--kitten-2496ED?logo=docker&logoColor=white" alt="Container image on GHCR"></a>
  <a href="https://github.com/Last-Neuron/chaos-kitten/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Last-Neuron/chaos-kitten"><img src="https://api.scorecard.dev/projects/github.com/Last-Neuron/chaos-kitten/badge" alt="OpenSSF Scorecard"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#use-it-from-your-coding-agent">Coding agents</a> ·
  <a href="#gate-pull-requests-in-ci">CI</a> ·
  <a href="https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/index.md">Docs</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/screenshots/report-overview.webp">
    <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/screenshots/report-overview-light.webp" width="860" alt="The HTML report of a scan of the bundled lab: risk score 99 of 100, 25 findings (4 critical, 12 high, 5 medium, 2 low, 2 info), 38 endpoints, 1,404 requests in 27.8 seconds, top categories MCP, data exposure, injection, misconfiguration, LLM and access control.">
  </picture>
</p>

## Why now

More API code is now written with AI coding agents, and it ships faster than
anyone can review it by hand. The classic API mistakes still get through: a
missing ownership check, a query built from strings, a debug endpoint left
open. At the same time, apps grow a second, agent-facing surface: MCP servers
that hand tools to models, and chat endpoints that pass user text to an LLM.
Attackers probe both, with automation of their own.

Chaos Kitten tests that whole surface the same way: it sends targeted requests
to the running API, compares each answer with a benign baseline, and reports
only what it can show with a request, a response and a `curl` command. The
core is deterministic code, so the same spec and config give the same plan,
in CI or on a laptop with no network beyond the target.

## Quickstart

Install it with the `demo` extra, start the intentionally vulnerable lab, and
scan it:

```bash
pipx install "chaos-kitten[demo]"   # or: pip install "chaos-kitten[demo]"
chaos-kitten demo                   # terminal 1: the lab on http://127.0.0.1:5000
chaos-kitten scan --demo            # terminal 2: scan it
```

> [!NOTE]
> 1.0.0 is not on PyPI yet. Until it is, install from a clone:
> `git clone https://github.com/Last-Neuron/chaos-kitten && pip install "./chaos-kitten[demo]"`.

The scan takes about half a minute and ends like this (our run, shortened):

```text
╭─ =^..^= ───────────────────────────────────────────────────────────────────────────────╮
│ Scan 20261222-153337-8a1ae0  completed  in 27.9s                                       │
│ target   http://127.0.0.1:5000  (Vulnerable Kitten Lab)                                │
│ coverage 40 endpoint(s), 272 attack case(s), 1411 request(s) sent, 0 blocked, 0 failed │
│ findings 26  4 critical · 13 high · 5 medium · 2 low · 2 info                          │
╰────────────────────────────────────────────────────────────────────────────────────────╯
 Severity   Confidence   Rule                                    Endpoint
 CRITICAL   certain      command_injection.marker                POST /mcp · tool run_diagnostics [host]
 CRITICAL   firm         sqli.error                              POST /api/login [username]
 HIGH       certain      prompt_injection.instruction-override   POST /api/assistant/chat [message]
 HIGH       firm         bola.cross_user                         GET /api/users/{user_id} [user_id]
 HIGH       firm         mcp.tool-poisoning                      POST /mcp · tool add_numbers
 ...
```

Open `chaos-kitten-reports/chaos-kitten-report.html`. It is one
self-contained file: every finding with its evidence, remediation, CWE and
OWASP ids, and a `curl` command that reproduces it. The
[Quickstart guide](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/quickstart.md)
walks through it.

## Scan your API

Write a config, check the plan without sending anything, then scan:

```bash
chaos-kitten init --yes --target https://staging.example.com --spec ./openapi.yaml
chaos-kitten scan --dry-run
chaos-kitten scan
```

A minimal `chaos-kitten.yaml` with two users, so the cross-user (BOLA) checks
can run:

```yaml
version: 1
target:
  base_url: https://staging.example.com
  spec: ./openapi.yaml            # OpenAPI 2/3.x, Postman or GraphQL; a file or URL
  # mcp_endpoints: [/mcp]         # MCP servers to scan too (or --mcp /mcp)
auth:
  identities:
    default:                      # the user the scan acts as
      type: bearer
      token: ${API_TOKEN}
    user_b:                       # a second ordinary user: enables BOLA checks
      type: bearer
      token: ${API_TOKEN_USER_B}
```

Only the target host is in scope, and the default mode never sends `DELETE`.
Read [Scope and safety](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/scope-and-safety.md)
before you point it at anything but a test environment. The full walkthrough
is [Your first real scan](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/first-scan.md).

## What it checks

Every rule, with its oracle and options, is in the
[rules reference](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/reference/rules.md).

| Family | Rules | OWASP |
| --- | --- | --- |
| Broken object level authorization | `bola.cross_user` (two users), `bola.enumeration` | API1:2023 |
| Broken function level authorization | `bfla.admin_function`: an ordinary user calls an administrator function | API5:2023 |
| Broken authentication | `auth.missing`, `jwt.alg_none`, `jwt.signature_strip`, `jwt.signature_corrupt`, `jwt.weak_secret` | API2:2023 |
| Property-level authorization and data exposure | `mass_assignment.reflected`, `mass_assignment.persisted`, `sensitive_data.exposure` | API3:2023 |
| Resource consumption | `rate_limit.missing` (`high` intensity) | API4:2023 |
| Business flows (opt-in) | `race.condition` (`--race`, destructive mode), `stateful.out-of-order` (`--stateful`) | API6:2023 |
| Server-side request forgery | `ssrf.metadata` | API7:2023 |
| Injection | `sqli.*`, `nosqli.*`, `command_injection.marker`, `ssti.evaluated`, `xss.reflected`, `xss.stored` | API8:2023, A03:2021 |
| File and XML handling | `path_traversal.file`, `xxe.file`, `xxe.error` | API8:2023 |
| Misconfiguration and leaks | `cors.*`, `http_methods.*`, `open_redirect.location`, `headers.missing`, `errors.stack_trace`, `secrets.exposed`, `banner.server`, `cookies.insecure`, `fuzz.unhandled-error` (`--fuzz`) | API8:2023 |
| **Agent-facing attack surface** | | |
| MCP tool poisoning | `mcp.tool-poisoning`: hidden instructions for the model in tool metadata | LLM01:2025, LLM03:2025 |
| MCP server without authentication | `mcp.auth-missing` | API2:2023 |
| Dangerous MCP tools | `mcp.dangerous-capability`: shell, file write, URL fetch, raw SQL, payments | LLM06:2025, API5:2023 |
| Injection through MCP tool arguments | the injection, path traversal and SSRF rules above (not XSS), sent as tool arguments; outside destructive mode only to tools annotated read-only | as above |
| Prompt injection | `prompt_injection.instruction-override`, proven with a token the model must assemble, so echoes cannot match | LLM01:2025 |
| System-prompt leakage | `prompt_injection.system-prompt-leak` | LLM07:2025 |

Each finding has a confidence (`tentative`, `firm` or `certain`), and a status
code alone is never reported above `info`. The agent-facing checks, their
oracles and their limits are described in
[MCP servers and LLM endpoints](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/mcp-and-llm.md).

## Use it from your coding agent

`chaos-kitten mcp` is an MCP server, so Claude Code, Cursor, VS Code and other
MCP clients can scan the API they are building, fix what it finds, and scan
again before they open a pull request. Install the `mcp` extra, then, for
Claude Code:

```bash
pipx install "chaos-kitten[mcp]"
claude mcp add chaos-kitten -- chaos-kitten mcp
```

The agent gets tools such as `scan_api`, `list_findings` and `get_finding`
(with the evidence and a `curl` reproduction), `diff_specs` and
`validate_config`. You stay in charge of what it may touch:

- Agents can scan only loopback and private-network targets, unless **you**
  pass `--allow-target` on the `chaos-kitten mcp` command line. Tool arguments
  cannot widen that.
- Destructive checks need `--allow-destructive` on the command line, and every
  scan has a request budget and a time limit.
- Everything that comes from the scanned app (paths, titles, response bodies)
  is returned in fields labelled `untrusted_target_data`, cleaned and capped,
  with a note that it is data, not instructions.

Scans started by an agent show up in `chaos-kitten serve` too. Cursor and
VS Code setup, the scan, fix, re-scan loop and a CI gate for agent-authored
pull requests are in
[Coding agents](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/coding-agents.md).

## Check the files that steer your agent

Coding agents obey the `AGENTS.md`, skills, hooks and MCP configs they find in a
project. `chaos-kitten audit` reads those files before an agent does and reports
hidden text, instructions against the user, commands that run downloaded code,
credentials, and MCP servers without a fixed version or with too much access. It
runs nothing and uses no network.

```bash
chaos-kitten audit                    # this project
chaos-kitten audit path/to/new-skill  # before you install it
```

See [Agent files](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/agent-files.md).

## Gate pull requests in CI

```yaml
# .github/workflows/api-security.yml
name: API security scan
on: [pull_request]
permissions:
  contents: read
jobs:
  chaos-kitten:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write          # SARIF upload to code scanning
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          target: https://staging.example.com
          spec: openapi.yaml
          mcp-endpoints: /mcp           # optional: MCP servers to scan too
          token: ${{ secrets.STAGING_API_TOKEN }}
          fail-on: high
```

Findings appear in GitHub code scanning and as pull request annotations, the
reports are uploaded as an artifact, and the step fails on a finding at or
above `fail-on`. `chaos-kitten diff` compares two versions of the spec, and
with `--scan` it scans only the endpoints that are new or changed. See
[GitHub Actions](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/ci/github-actions.md),
[a gate for agent-authored pull requests](https://github.com/Last-Neuron/chaos-kitten/blob/main/examples/ci/agent-pr-gate.yml),
[spec diff](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/ci/spec-diff.md),
and [GitLab, Jenkins, Azure and plain Docker](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/ci/gitlab-and-others.md).

Already have findings? `chaos-kitten accept <scan> --all --reason "..."` notes them in a
file. With `--accepted` a scan still reports them, but fails only on new or more severe
ones. See
[Accept findings](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/tuning-false-positives.md#accept-findings-fail-only-on-new-ones).

Exit codes are stable: `0` clean, `1` findings at or above `--fail-on`, `2`
usage or setup error, `3` incomplete scan, `130` interrupted.

## Dashboard

```bash
chaos-kitten serve
```

A local web dashboard and REST API on `http://127.0.0.1:8484`: scan history
(from the CLI too), live progress, findings with their evidence, report
downloads and a form to start new scans. Nothing is loaded from the internet.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/screenshots/dashboard-scan.webp">
    <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/screenshots/dashboard-scan-light.webp" width="860" alt="The dashboard's scan view for the lab: phases, 38 endpoints, 1,732 requests, severity counters and the findings table, led by an OS command injection in the MCP tool run_diagnostics and SQL injection in POST /api/login.">
  </picture>
</p>

## Safe by default

| Guard rail | Default |
| --- | --- |
| Scope | The target host only (its port, 80 and 443). Other hosts must be listed in `safety.allowed_domains`. Cloud metadata addresses are always blocked. |
| Non-destructive mode | No `DELETE` or `PURGE` and no method overrides to them. No operation whose name has a destructive verb (delete, cancel, revoke, reset, logout and more). MCP tools are called only when annotated read-only. The fuzz, stateful and mass-assignment tests update only objects the scan created. |
| Still sent | `POST`, `PUT` and `PATCH` with attack payloads, so records can get odd values. Use a staging environment. |
| Budgets | 10,000 requests per scan; optional time limit. |
| Rate limit | 10 requests per second per host, 5 in flight; `Retry-After` honoured. |
| Dry run | `--dry-run` builds and logs every attack request without sending it (a spec given as a URL is still downloaded). |
| Audit log | Every request sent or refused, in the scan's `audit.jsonl` (no bodies, credentials redacted). |
| Redaction | Credentials are redacted in reports and the audit log. Payloads and response excerpts are kept as evidence. |

What non-destructive mode does and does not prevent is spelled out in
[Scope and safety](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/scope-and-safety.md#what-non-destructive-means).

## Install

| How | Command |
| --- | --- |
| pipx | `pipx install chaos-kitten` |
| pip | `pip install chaos-kitten` |
| From a clone | `pip install "./chaos-kitten[demo]"` |
| Docker | the image `ghcr.io/last-neuron/chaos-kitten`, see [Installation](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/installation.md#docker) |

Python 3.10 to 3.13 on Linux, macOS or Windows. The core install scans REST,
GraphQL, MCP servers and LLM endpoints, writes every report format but PDF,
and serves the dashboard. Extras add the rest:

| Extra | Install | Adds |
| --- | --- | --- |
| `demo` | `pip install "chaos-kitten[demo]"` | The vulnerable lab (`chaos-kitten demo`). |
| `mcp` | `pip install "chaos-kitten[mcp]"` | `chaos-kitten mcp` for coding agents. Scanning MCP servers does not need it. |
| `ai` | `pip install "chaos-kitten[ai]"` | The optional AI assistant (Anthropic, OpenAI or a local Ollama model). |
| `mfa` | `pip install "chaos-kitten[mfa]"` | TOTP codes for login flows behind MFA. |
| `pdf` | `pip install "chaos-kitten[pdf]"` | PDF reports (WeasyPrint; needs Pango from your OS). |
| `all` | `pip install "chaos-kitten[all]"` | All of the above. |

Details, Docker tags and `chaos-kitten doctor`:
[Installation](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/installation.md).

## Optional AI assistant

Scans need no LLM, and the prompt-injection checks do not use one either.
With the `ai` extra installed and `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` set
(or a local Ollama model configured), an assistant turns on. It can focus a
scan on a goal in plain words (`--goal`), suggest extra payloads, and triage
findings. It can only lower a finding's confidence, never raise
it or change its severity, and every suggested payload passes the same
safety checks as the built-in ones. Calls are capped per scan
(`llm.max_calls`, 50 by default). Before anything is sent, credentials and
key-shaped strings are redacted and target text is wrapped as data. Response
excerpts can still contain business data, so use Ollama or `--no-llm` when
that matters. See [LLM assistant](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/llm-assistant.md).

## Benchmark

The repository ships the Vulnerable Kitten Lab, a deliberately insecure API
(REST, an MCP server and a chat assistant) with 27 expected findings and safe
control endpoints and tools that must stay clean. Each run is scored only
against the expectations its modes can reach: 24 need no opt-in mode, 2 more
need `--stateful`, and 1 needs `--race` with destructive mode. Our runs on
2026-12-22:

| Run | Expected findings found | Findings on safe controls | Total findings | Requests | Time |
| --- | --- | --- | --- | --- | --- |
| `chaos-kitten scan --demo` | 24 of 24 | 0 | 26 | 1,411 | 28 s |
| `--stateful` | 26 of 26 | 0 | 28 | 1,423 | 28 s |
| `--fuzz --fuzz-level 3` | 24 of 24 | 0 | 34 | 1,912 | 38 s |
| `--race --allow-destructive` | 25 of 25 | 0 | 27 | 1,492 | 30 s |

The totals include findings the lab file lists as likely extras, such as
missing security headers and, with `--fuzz`, server errors on invalid input.
A lab built for the scanner is not your API: these numbers show that the
checks work, not how many real bugs a scan will find. The lab's assistant is a
simulated model, so results against real LLMs have not been measured. The
ground truth is in
[`expected_findings.yaml`](https://github.com/Last-Neuron/chaos-kitten/blob/main/examples/demo_api/expected_findings.yaml),
and CI scores a scan of the lab against it on every pull request.

## How it compares

- For broad web app coverage, crawling or a manual testing proxy, use ZAP or Burp Suite; for known CVEs across many hosts, use Nuclei.
- For crashes and contract violations, use Schemathesis; it pairs well with Chaos Kitten. To red-team a model itself, use garak or promptfoo.
- Use Chaos Kitten for spec-driven security checks of your own APIs and their MCP and LLM endpoints, with evidence, in CI or from a coding agent.

Where each tool is the better choice: [Comparison](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/project/comparison.md).

## Documentation

- [Documentation home](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/index.md)
- Get started: [Installation](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/installation.md),
  [Quickstart](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/quickstart.md),
  [Your first real scan](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/getting-started/first-scan.md)
- Guides: [Authentication](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/authentication.md),
  [Scope and safety](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/scope-and-safety.md),
  [Inputs](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/inputs.md),
  [MCP servers and LLM endpoints](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/mcp-and-llm.md),
  [Coding agents](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/coding-agents.md),
  [GitHub Actions](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/ci/github-actions.md),
  [Dashboard](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/dashboard.md),
  [LLM assistant](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/llm-assistant.md),
  [Reports](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/reports.md),
  [Tuning false positives](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/tuning-false-positives.md),
  [Advanced modes](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/advanced-modes.md),
  [Writing profiles](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/writing-profiles.md)
- Reference: [CLI](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/reference/cli.md),
  [Configuration](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/reference/configuration.md),
  [Rules](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/reference/rules.md),
  [Exit codes](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/reference/exit-codes.md)
- Project: [Roadmap](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/project/roadmap.md),
  [FAQ](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/project/faq.md),
  [Migrating from 0.x](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/project/migration-0.x-to-1.0.md),
  [Changelog](https://github.com/Last-Neuron/chaos-kitten/blob/main/CHANGELOG.md)

## Contributing

Contributions are welcome, from a typo fix to a new check. A good first step
is an attack profile: a YAML file with payloads and a built-in check, which you
can check with `chaos-kitten profiles validate <file>` and test against the lab.
Start with [CONTRIBUTING.md](https://github.com/Last-Neuron/chaos-kitten/blob/main/CONTRIBUTING.md)
and [Writing profiles](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/guides/writing-profiles.md).
Please follow the [code of conduct](https://github.com/Last-Neuron/chaos-kitten/blob/main/CODE_OF_CONDUCT.md).

## Security

To report a vulnerability in Chaos Kitten itself, do not open a public issue.
Follow the [security policy](https://github.com/Last-Neuron/chaos-kitten/blob/main/SECURITY.md).
A false positive or a missed finding in a scan is a normal issue: use the
"False positive / false negative" issue form.

## Legal notice

Chaos Kitten sends attack traffic. Use it only on systems you own or have
written permission to test. Unauthorized testing is illegal in most countries,
and you are responsible for how you use this tool. Prefer a staging
environment with test data; see
[Safety and legal](https://github.com/Last-Neuron/chaos-kitten/blob/main/docs/project/safety-and-legal.md).

## License and credits

MIT, see [LICENSE](https://github.com/Last-Neuron/chaos-kitten/blob/main/LICENSE).

Chaos Kitten is a [Last Neuron](https://github.com/Last-Neuron) project, built
with its contributors:

<p align="center">
  <a href="https://github.com/Last-Neuron/chaos-kitten/graphs/contributors">
    <img src="https://contrib.rocks/image?repo=Last-Neuron/chaos-kitten" alt="Contributors to Chaos Kitten">
  </a>
</p>
