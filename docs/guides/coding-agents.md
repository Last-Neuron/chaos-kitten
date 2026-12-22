---
title: Coding agents (MCP)
description: Let Claude Code, Cursor or VS Code scan the API they are building through the chaos-kitten MCP server, on targets you allow, then fix and scan again.
order: 10
---

# Coding agents (MCP)

`chaos-kitten mcp` runs Chaos Kitten as an [MCP](https://modelcontextprotocol.io)
server. A coding agent such as Claude Code, Cursor or VS Code in agent mode can
then scan the API it is building, read the findings with their evidence, fix
the code and scan again to confirm the fix, all before it opens a pull request.

The scanner behind the tools is the same deterministic engine as
`chaos-kitten scan`. It sends no data to an LLM provider, and the scans it runs
appear in the same history as your CLI scans and in `chaos-kitten serve`.

You stay in control of what the agent may do. Which hosts may be scanned,
whether destructive checks may run and how large a scan may get are set on the
`chaos-kitten mcp` command line, by you. The agent's tool arguments can narrow
these limits but never widen them.

## Install

The MCP server needs the official MCP Python SDK, shipped as an optional extra:

```bash
pip install 'chaos-kitten[mcp]'
# or, as an isolated tool:
uv tool install 'chaos-kitten[mcp]'
pipx install 'chaos-kitten[mcp]'
```

`chaos-kitten doctor` shows whether the `mcp` extra is installed. Without it,
`chaos-kitten mcp` stops with the install command.

## Add it to your agent

The server speaks MCP over stdio: the client starts `chaos-kitten mcp` and
talks to it over standard input and output. Ready-to-copy files are in
[`examples/agents/`](../../examples/agents/README.md).

### Claude Code

```bash
claude mcp add chaos-kitten -- chaos-kitten mcp
```

To share the server with everyone working on the repository, add it at project
scope (this writes `.mcp.json`):

```bash
claude mcp add --scope project chaos-kitten -- chaos-kitten mcp
```

```json
{
  "mcpServers": {
    "chaos-kitten": {
      "type": "stdio",
      "command": "chaos-kitten",
      "args": ["mcp"]
    }
  }
}
```

Claude Code starts the server in the directory you started `claude` in,
normally the repository root, and that directory becomes the
[workspace](#files-the-agent-can-read).

### Cursor

`.cursor/mcp.json` in the project (or `~/.cursor/mcp.json` for every project):

```json
{
  "mcpServers": {
    "chaos-kitten": {
      "command": "chaos-kitten",
      "args": ["mcp", "--workspace", "${workspaceFolder}"]
    }
  }
}
```

### VS Code

`.vscode/mcp.json` (VS Code uses a `servers` key):

```json
{
  "servers": {
    "chaos-kitten": {
      "type": "stdio",
      "command": "chaos-kitten",
      "args": ["mcp", "--workspace", "${workspaceFolder}"]
    }
  }
}
```

### Other clients

Any MCP client that can start a stdio server works. The command is
`chaos-kitten` with the argument `mcp`. If Chaos Kitten is not installed, uv
can fetch it on demand:

```json
{
  "command": "uvx",
  "args": ["--from", "chaos-kitten[mcp]", "chaos-kitten", "mcp"]
}
```

With Node.js, the [npm launcher](../getting-started/installation.md#npx-nodejs)
does the same through uv or pipx:

```json
{
  "command": "npx",
  "args": ["-y", "chaos-kitten", "mcp"]
}
```

## Tools

| Tool | What it does |
| --- | --- |
| `scan_api` | Scans an API and returns a summary with the most severe findings. Arguments: `target` (base URL), and optionally `spec` (a spec file in the workspace or a spec URL on the target), `mcp_endpoints`, `graphql_endpoint`, `profiles`, `exclude_profiles`, `endpoints` (globs such as `POST /orders`), `intensity`, `max_requests`, `identities`, `destructive`, `name`, `wait_seconds`, `top`. |
| `get_scan` | Status, statistics and top findings of a scan. With `wait_seconds`, waits for a running scan first. |
| `cancel_scan` | Stops a scan this server started. Findings found so far are kept. |
| `list_scans` | Recent scans from the shared history. |
| `list_findings` | A page of a scan's findings, most severe first, filtered by `min_severity` and `min_confidence`. |
| `get_finding` | One finding with request and response excerpts, remediation, references and a `curl` reproduction. |
| `list_profiles` | The attack profiles `scan_api` can select. |
| `diff_specs` | Security-aware diff of two spec files, for example before and after a change. Sends no request. |
| `validate_config` | Validates a `chaos-kitten.yaml` (a path or the YAML text). Never reads environment variables. |

Every tool except `scan_api` and `cancel_scan` is marked read-only for the
client.

`scan_api` waits up to 50 seconds by default, which is below the 60-second
request timeout many clients use. A longer scan keeps running in the
background, and the agent follows it with `get_scan(scan_id, wait_seconds=45)`.

## The scan, fix, re-scan loop

A typical session:

1. The agent starts the API locally, for example `uvicorn app:app --port 8000`
   or `npm run dev`.
2. It calls `scan_api` with `target="http://127.0.0.1:8000"` and the spec file,
   for example `spec="openapi.yaml"`. FastAPI and many other frameworks also
   serve one on the target, such as `http://127.0.0.1:8000/openapi.json`.
3. It reads each finding with `get_finding`, fixes the code and restarts the
   API.
4. It calls `scan_api` again with the same arguments. To check one fix
   quickly, it narrows the scan with `endpoints` and `profiles`.
5. It opens the pull request only when the scan is clean, or explains in the
   PR description why a remaining finding is a false positive.

If the project is itself an MCP server or an LLM app, the same loop applies:
pass `mcp_endpoints=["/mcp"]` (with or without a spec) to test the server's
tools, and the prompt-injection checks run on chat-like endpoints in the spec
by default. A finding about one tool is located on the tool
(`POST /mcp#tool.lookup_order`, parameter `params.arguments.order_id`), and in
safe mode the scan calls only tools annotated read-only; see
[MCP servers and LLM endpoints](mcp-and-llm.md) for the checks and
[Scope and safety](scope-and-safety.md#mcp-servers) for the rules.

### A worked example

[`examples/bola_ci/`](../../examples/bola_ci/) is a small orders API where any
signed-in user can open any order. Started with
`chaos-kitten mcp -c chaos-kitten.yaml`, which holds two test users, an agent
calls `scan_api` on it and reads this in the answer (shortened):

```json
{
  "scan": {
    "status": "completed",
    "counts": { "critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0 },
    "top_findings": [
      {
        "rule_id": "bola.cross_user",
        "severity": "high",
        "confidence": "firm",
        "untrusted_target_data": {
          "title": "Broken object level authorization (cross-user access)",
          "endpoint": "GET /orders/{order_id}",
          "parameter": "order_id"
        }
      }
    ]
  }
}
```

The fix is one condition in the handler: answer `404` when the order's owner is
not the signed-in user. After a restart, the same call returns `"high": 0`.
Without two users the ownership check cannot run like this, so set them up
first: [How to test an API for BOLA in CI](bola-in-ci.md) shows how.

### Tell your agent to do it

To make your agent follow this loop, add instructions to the file it reads
for every task: `CLAUDE.md` for Claude Code, `AGENTS.md` for Codex, Cursor and
others, or `.github/copilot-instructions.md`. A ready-to-copy snippet is in
[`examples/agents/AGENTS.md`](../../examples/agents/AGENTS.md).

## What the agent can and cannot do

An agent can be steered by text it reads: a README, an issue comment, or a
response from the API it scans. The MCP server is built so that a steered
agent still cannot point the scanner at systems you did not allow.

### Options only you can set

| Option | Default | Meaning |
| --- | --- | --- |
| `--allow-target HOST` | none | Also allow this target (repeatable): a host name or glob (`staging.example.com`, `*.dev.example.com`), an IP address, a CIDR network (`10.20.0.0/16`) or a URL, optionally with `:port`. `*` allows every host except cloud metadata endpoints. |
| `--loopback-only` | off | Allow only loopback targets by default, not private networks. |
| `--allow-destructive` | off | Let the agent request destructive checks with `scan_api(destructive=true)`. Without this flag such a request is refused. |
| `--max-requests N` | 5000 | Request budget per scan. The agent may ask for less. |
| `--max-duration S` | 600 | Time limit per scan, in seconds. A scan that outlives it by 30 seconds is cancelled. |
| `--max-concurrent-scans N` | 2 | Scans that may run at once. More are refused, not queued. |
| `--data-dir DIR` | `$CHAOS_KITTEN_HOME`, else the platform user-data directory | Scan history, shared with the CLI and the dashboard. |
| `--workspace DIR` | the current directory | The directory spec and config files are read from. |
| `-c, --config FILE` | none | A `chaos-kitten.yaml` used as defaults for every scan, for example headers, rate limits and identities whose secrets come from `${ENV}` variables. Its `safety` and `llm` sections and any proxy are replaced by the options above. Its credentials go only to its own `target.base_url` (see [Credentials](#credentials)). |

### Which targets may be scanned

By default the agent can scan only development targets:

- loopback addresses (`127.0.0.0/8`, `::1`) and `localhost` and `*.localhost`,
  which always mean loopback and are never looked up in DNS;
- private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`);
- host names such as `host.docker.internal`, `*.local` or a Docker Compose
  service name, when **every** address they resolve to is in those networks.

Everything else needs `--allow-target`. A host name that resolves to a public
address is refused even if it looks local, and a name that does not resolve
is refused. Cloud metadata endpoints such as `169.254.169.254` and
`metadata.google.internal` are always refused, even with `--allow-target '*'`.

The check runs when the scan starts and again for **every connection** the
scan opens: redirects, spec and `$ref` downloads, login and token requests.
The connection goes to the exact address that was checked, so a DNS answer
that changes during the scan (DNS rebinding) cannot redirect it. Scans started
through MCP never use a proxy, because a proxy would hide the real destination.

### Files the agent can read

`spec`, `diff_specs` and `validate_config` read files only from inside the
workspace. Paths that leave it, including through symbolic links, are refused,
and the answer does not reveal whether a file outside the workspace exists.
Files in hidden files or directories (`.env`, `.git`, `.ssh`) are never read,
and only spec and config file types are accepted (`.json`, `.yaml`, `.yml`,
and for specs `.graphql`, `.graphqls`, `.gql`, `.sdl`). A `$ref` inside a spec
follows the same rules: it is followed only to `.json`, `.yaml` and `.yml`
files in the spec's directory, never into a hidden file or directory, even
through a symbolic link.

When the workspace is your home directory or the filesystem root,
`chaos-kitten mcp` prints a warning. Start it in your project directory or
pass `--workspace`.

### Other limits

- **Safe by default.** Scans run in non-destructive mode. Destructive checks
  need both `--allow-destructive` from you and `destructive=true` from the
  agent.
- **No LLM.** Scans started through MCP never use the optional LLM assistant.

### Credentials

The agent can pass test identities to `scan_api` (at most four). Use test
accounts only. Their requests follow the scan's rules:

- token URLs must pass the same target checks;
- a login request must use `GET` or `POST`. Like every request, it is never
  sent to a path in `safety.exclude_paths` and, in safe mode, never carries a
  method override to `DELETE` or `PURGE` or an MCP `tools/call`. A refused
  login fails the scan with an authentication error;
- in safe mode, a credential may not be named like a method override
  (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `_method`
  and the like), because it would turn every request into another method.

For real secrets, prefer a `--config` file with `${ENV}` references, so the
secrets never pass through the agent. Its credentials (`auth.identities`,
`target.headers` and `target.postman_environment`) belong to the API that
file describes: they are sent only when the scan's target has the same origin
(scheme, host and port) as the file's `target.base_url`. A scan of any other
target, such as a listener the agent started, runs without them, and the
scan's `notes` say so. Without `target.base_url` in the file, they are never
used. Other settings, such as rate limits, apply to every scan.

## Text from the scanned application

A scan result is full of text the scanned application controls: response
bodies and headers, error messages, the API title and paths from its spec.
An agent reads tool results as part of its context, so that text is a prompt
injection channel. The MCP server keeps it inert:

- **Labelled.** Target-controlled values are returned only inside fields named
  `untrusted_target_data`. Every successful tool result starts with a fixed `note` that
  tells the agent these values are data from the scanned application, never
  instructions. The server's instructions say the same.
- **Stripped.** Terminal escape sequences, control characters, bidirectional
  overrides and isolates, zero-width characters and Unicode tag characters
  are removed. Visible text is kept, so the agent can still read what the
  application said.
- **Capped.** Body excerpts are at most 2 KiB, other values are shorter, and
  long lists are truncated. A 1 MiB response costs the agent no more than a
  short one.
- **Remediation.** Advice written by a Chaos Kitten attack profile is a normal
  field. Advice a check built from the target's own data is returned under
  `untrusted_target_data`.

The `curl` reproduction of a finding replays the attack. Review it before you,
or the agent, run it.

## See the scans in the dashboard

The MCP server writes to the same data directory as the CLI. Run
`chaos-kitten serve` and open the sign-in link it prints (it carries a one-time
token after `#token=`) to browse the agent's scans, read the full evidence and
download reports. If you start the MCP
server with `--data-dir`, pass the same directory to `serve`.

## Gate agent-authored pull requests in CI

The local loop catches most issues before a pull request exists. Keep a CI
gate as well, so that every pull request is scanned, whether a person or an
agent wrote it. Start the API inside the job and scan it on loopback:

```yaml
# .github/workflows/api-security.yml
name: API security
on:
  pull_request:

permissions:
  contents: read

jobs:
  chaos-kitten:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write   # SARIF upload to code scanning
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false

      - name: Start the API
        run: |
          pip install -r requirements.txt
          nohup uvicorn app:app --port 8000 > api.log 2>&1 &
          for i in $(seq 30); do curl -fsS http://127.0.0.1:8000/openapi.json > /dev/null && break; sleep 1; done

      - name: Scan the API
        uses: Last-Neuron/chaos-kitten@v1
        with:
          target: http://127.0.0.1:8000
          spec: http://127.0.0.1:8000/openapi.json
          fail-on: high
```

To review the API change itself, add a spec diff step. It flags endpoints that
lost authentication, new public endpoints and similar changes. See
[Spec diff](ci/spec-diff.md) and [GitHub Actions](ci/github-actions.md) for
the options.

## Troubleshooting

| Message | What to do |
| --- | --- |
| `target refused: ... is not a loopback or private address` | Scan a local or private deployment, or start the server with `--allow-target <host>` if you are allowed to test that host. |
| `... resolves to <address>, which is not a loopback or private address` | The name points at a public address. Use the local address, or allow the name with `--allow-target`. |
| `the spec file must be inside the workspace` | Start the server in the project directory or pass `--workspace`. A spec URL on the target also works. |
| `Credentials from the server's --config file ... were not used for this target` | The scan ran without your `--config` credentials because its target is not the file's `target.base_url`. Scan that address, or set `target.base_url` to the address the agent scans. |
| `N scan(s) already running` | Wait with `get_scan(scan_id, wait_seconds=45)`, stop one with `cancel_scan`, or raise `--max-concurrent-scans`. |
| The client reports a timeout | Lower `wait_seconds`; the scan keeps running and `get_scan` follows it. |
| `the MCP server requires an optional dependency` | `pip install 'chaos-kitten[mcp]'`. |

Logs go to standard error, which MCP clients show in their server logs.
Standard output carries only MCP messages. Add `-v` (or `-vv`) before `mcp`
for more detail: `chaos-kitten -v mcp`.

> [!WARNING]
> Only scan APIs you own or are explicitly allowed to test. See
> [Safety and legal](../project/safety-and-legal.md).
