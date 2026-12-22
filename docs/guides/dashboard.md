---
title: Dashboard
description: Browse scan history, follow scans live, filter findings and start new scans with chaos-kitten serve, plus the REST API behind it.
order: 6
---

# Dashboard

`chaos-kitten serve` starts a local web dashboard and the REST API behind it.
It shows the same scan history the CLI writes, so scans you run from the
terminal appear there too.

```bash
chaos-kitten serve
```

It prints a sign-in link:

```text
Dashboard: http://127.0.0.1:8484/#token=3q2-…
```

Open that link (or pass `--open` to have `serve` open it for you). The
dashboard and its JavaScript are bundled in the Python package; nothing is
loaded from the internet.

In the dashboard you can:

- list past and running scans, with status, severity counts and duration;
- follow a running scan live, and cancel it;
- filter findings by severity, confidence and category, search them, and read
  the evidence and `curl` reproduction of each one;
- download any report format for any scan, or open the HTML report;
- start a new scan, with the usual profile, intensity, safety and identity
  options. The API spec is optional: give a spec URL or paste one, or let the
  scan find it at the target's well-known locations (`/openapi.json`,
  `/openapi.yaml`, `/swagger.json`, …). **Preview** shows the endpoints the
  scan would test before you start it;
- add **MCP servers** to a scan: the paths (or in-scope URLs) of Model Context
  Protocol servers on the target, such as `/mcp`, one per row. **Preview**
  lists their tools with the default identity's credentials, and marks the
  tools a safe scan skips because they may change state. With MCP servers and
  no spec, only the MCP servers are scanned (no spec is looked for), so give
  the spec too to scan the REST API as well. This is the CLI's `--mcp` and
  the config's `target.mcp_endpoints`;
- read MCP and LLM findings: MCP endpoints show as `POST /mcp · tool
  read_file`, the evidence decodes JSON-RPC and Server-Sent-Events answers
  into the tool output an agent would read, and OWASP chips link to the
  API Top 10 (2023), Top 10 (2021) and LLM Top 10 (2025) pages;
- browse the attack profiles.

![A finding open in the scan view: SQL injection in POST /api/login, with the explanation, the evidence that matched and the attack request, its Authorization header redacted.](../assets/dashboard/scan-finding.png)

![The New scan page: the lab's spec loaded from a URL, its two MCP servers (/mcp and /mcp-secure) and the endpoint preview counting REST endpoints and MCP tools, with a summary of the scan settings next to the Launch button.](../assets/dashboard/new-scan.png)

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Address to bind. |
| `--port` | `8484` | Port. |
| `--token` | `$CHAOS_KITTEN_SERVER_TOKEN`, else a random token per run | The API token (`Authorization: Bearer <token>`). |
| `--no-token` | | Turn API authentication off. Only allowed on a loopback address. |
| `--data-dir` | `$CHAOS_KITTEN_HOME`, else the platform user-data directory | Where scans are stored. |
| `--open` / `--no-open` | `--no-open` | Open the dashboard in a browser tab on start. |
| `--max-concurrent-scans` | `2` | Scans that run in parallel; more are queued. |

## Signing in

The API always needs a token unless you turn auth off with `--no-token`.
Without `--token` or `$CHAOS_KITTEN_SERVER_TOKEN`, `serve` generates a random
token for that run, like Jupyter does, and prints it in the link's
`#fragment`. Browsers never send the fragment to the server, so the token does
not end up in access logs or proxy logs.

When the dashboard opens the link, it keeps the token in the tab's
`sessionStorage` and removes it from the address bar, so it is not kept in
your history or shared with a copied URL. Each tab signs in separately and
the token is forgotten when the tab is closed. Reloading the tab keeps you
signed in.

If a tab has no token, or the token is wrong (for example after `serve`
restarted with a new random token), the dashboard asks for one. Paste either
the whole printed link or just the token. **Settings → Forget token** signs
the tab out.

For a token that survives restarts, set it yourself:

```bash
export CHAOS_KITTEN_SERVER_TOKEN="$(openssl rand -hex 32)"
chaos-kitten serve
```

`--no-token` is meant for a single-user machine: any program or user on that
machine can then drive the API, so `serve` refuses it on any address other
than loopback.

## Exposing it beyond your machine

The server can start scans, so anyone who can reach it can make your machine
send attack traffic. By default it binds to `127.0.0.1` only.

- Any other address keeps token auth on; `serve` refuses `--no-token` there.
  Prefer a long token from the environment over `--token` on the command line,
  where other users can read it in the process list.

```bash
export CHAOS_KITTEN_SERVER_TOKEN="$(openssl rand -hex 32)"
chaos-kitten serve --host 0.0.0.0
```

- Put it behind TLS (a reverse proxy) if it leaves a trusted network.
- The server refuses state-changing requests whose `Origin` is another web
  site, and with `--no-token` it also refuses any `Host` header but a loopback
  name, so other web pages cannot drive it (CSRF, DNS rebinding).
- Scans started from the dashboard follow the same scope and safety rules as
  CLI scans. Interactive mode is not available from the server.

## With Docker

```bash
docker run --rm -p 127.0.0.1:8484:8484 -v chaos-kitten-data:/data \
  ghcr.io/last-neuron/chaos-kitten:1 serve --host 0.0.0.0
```

Inside the container the server must listen on `0.0.0.0`; publishing the port
on `127.0.0.1` keeps it reachable from your machine only. Open the
`Dashboard:` link from the container's output.

The repository's `docker/docker-compose.yaml` has a `dashboard` profile that serves
the dashboard on `127.0.0.1:8484` with a persistent volume:

```bash
docker compose -f docker/docker-compose.yaml --profile dashboard up -d dashboard
docker compose -f docker/docker-compose.yaml logs dashboard | grep Dashboard   # the sign-in link
```

Set `CHAOS_KITTEN_SERVER_TOKEN` before `up` for a token that survives
restarts.

## Where scans are stored

Each scan gets a directory under `<data dir>/scans/<scan id>/`:

| File | Content |
| --- | --- |
| `scan.json` | The scan result (same shape as the JSON report). |
| `summary.json` | A small summary, so listing scans stays fast. |
| `events.jsonl` | Progress events, replayed when you open a scan. |
| `findings.jsonl` | Findings as they were found. |
| `audit.jsonl` | Every request sent or blocked, without bodies. |
| `config.json` | The effective configuration, with secrets redacted. |
| `reports/` | Report files rendered for this scan. |

Directories are created readable by your user only, because they contain
vulnerability evidence. Scan ids look like `20261213-101500-3f9a1c` (UTC time
plus a random suffix), so they sort by date.

`chaos-kitten scans list`, `scans show <id>`, `scans open <id>` and
`scans delete <id>` work on the same directory from the terminal.
`scans delete` refuses a scan that is still running. `--force` deletes one
left behind by a killed process or container.

## REST API

The dashboard is a client of a small JSON API under `/api/v1`, which you can
also script against. Send `Authorization: Bearer <token>` with every request
(only `/api/v1/health` is open).

| Method and path | Does |
| --- | --- |
| `GET /api/v1/health` | Liveness and version. |
| `GET /api/v1/info` | Version, data directory, whether auth is required, LLM and extras status. |
| `GET /api/v1/scans` | List scans (`status`, `q`, `limit`, `offset`). |
| `POST /api/v1/scans` | Start a scan (`mcp_endpoints` adds MCP servers). Returns `202` with a scan summary. |
| `GET /api/v1/scans/{id}` | Full scan result; coverage entries of MCP servers and tools carry an `mcp` label. |
| `DELETE /api/v1/scans/{id}` | Cancel if running and delete its data. |
| `POST /api/v1/scans/{id}/cancel` | Cancel a running scan. |
| `GET /api/v1/scans/{id}/findings` | Findings (`severity`, `confidence`, `category`, `q`). |
| `GET /api/v1/scans/{id}/findings/{finding id}` | One finding. |
| `GET /api/v1/scans/{id}/events` | Server-sent events: history, then live progress. |
| `GET /api/v1/scans/{id}/report?format=sarif` | Download a report in any format (`&inline=1` shows HTML in the browser). |
| `GET /api/v1/profiles`, `GET /api/v1/profiles/{id}` | Attack profiles. |
| `POST /api/v1/specs/preview` | Parse a spec (or discover one from `base_url`) and list its endpoints without scanning; with `mcp_endpoints`, also list the tools of those MCP servers. |
| `GET /api/v1/config/defaults` | Default settings for new scans. |

Errors look like `{"error": {"code": "not_found", "message": "..."}}`.

The event stream sends each event with its sequence number as the SSE `id`.
After a dropped connection, reconnect with `Last-Event-ID: <last id>` (or
`?after=<last id>`) to get only what you missed; the stream ends after the
`scan.finished` event, and answers `204 No Content` when the scan is over and
nothing is left to replay. The dashboard reads the stream with `fetch()` so it
can send the `Authorization` header. The server still accepts the token as
`?token=` on the event stream only, for `EventSource` clients. The parameter
name must be spelled exactly `token` (a percent-encoded name such as `%74oken`
is refused), and the value is masked as `token=***` in the access log. This is
deprecated, because URLs end up in logs and browser history, and it logs a
warning.

`spec_url` may include `user:password@`. The credentials are sent to that
origin only (kept on same-origin redirects, dropped on others) and are never
echoed back: the preview's `source` and the stored scan show `user:***@`, `***@`
(a key given as the username) or the bare URL.

Example: start a scan and download its SARIF report. `spec_url` is optional;
without it (and without `spec_content`) the scan probes the target's
well-known spec locations.

```bash
api=http://127.0.0.1:8484/api/v1
auth="Authorization: Bearer $CHAOS_KITTEN_SERVER_TOKEN"

id=$(curl -s -H "$auth" -H 'Content-Type: application/json' \
  -d '{"target": "http://127.0.0.1:5000", "spec_url": "http://127.0.0.1:5000/openapi.yaml", "intensity": "low"}' \
  "$api/scans" | jq -r .id)

curl -s -N -H "$auth" "$api/scans/$id/events"   # live progress until scan.finished
curl -s -H "$auth" "$api/scans/$id" | jq .status
curl -s -H "$auth" -o report.sarif "$api/scans/$id/report?format=sarif"
```

### MCP servers

`POST /api/v1/scans` takes `mcp_endpoints`, the scan's
`target.mcp_endpoints`: up to 20 Streamable HTTP MCP endpoints, each a path on
the target (`/mcp`) or an absolute http(s) URL whose host is the target's or
in `safety.allowed_domains`. Invalid entries are a `422` on
`body.mcp_endpoints`. With `mcp_endpoints` and neither `spec_url` nor
`spec_content`, the scan covers the MCP servers only and its `spec_source` is
`mcp:/mcp,...`; give the spec as well to scan the REST API too.

```bash
curl -s -H "$auth" -H 'Content-Type: application/json' \
  -d '{"target": "http://127.0.0.1:5000", "spec_url": "http://127.0.0.1:5000/openapi.yaml", "mcp_endpoints": ["/mcp", "/mcp-secure"]}' \
  "$api/scans"
```

In `GET /api/v1/scans/{id}`, each MCP server is a `POST /mcp` coverage entry
and each of its tools a `POST /mcp#tool.<name>` entry. Both carry an `mcp`
label (`null` for REST and GraphQL operations):

```json
{"key": "POST /mcp#tool.read_file", "method": "POST", "path": "/mcp",
 "mcp": {"endpoint": "/mcp", "kind": "tool", "tool": "read_file"}, "...": "..."}
```

Findings use the same keys: a finding on a tool has `endpoint`
`POST /mcp#tool.read_file` (its `path` is `/mcp#tool.read_file`), and a
finding on the server itself, such as a missing authentication requirement,
has `POST /mcp`. The `findings` count of a coverage entry counts the findings
with its key, and `q=/mcp#tool.read_file` lists them.

`POST /api/v1/specs/preview` previews MCP endpoints the way the scan lists
them: `initialize`, then every page of `tools/list`, through the same scoped,
rate-limited and audited HTTP client, with no `tools/call`. Send the target as
`base_url`, and the credentials of the `default` identity in `auth` when the
servers need them (same shape as in `POST /api/v1/scans`).
`allowed_domains` puts the hosts of absolute MCP URLs in scope.

```bash
curl -s -H "$auth" -H 'Content-Type: application/json' \
  -d '{"base_url": "http://127.0.0.1:5000", "mcp_endpoints": ["/mcp"]}' \
  "$api/specs/preview" | jq '.endpoints[] | {key, mcp}'
```

- Without `spec_url` and `spec_content`, the preview lists the MCP servers
  only (`spec_format` `mcp`), as the scan would; it is a `422` on
  `body.mcp_endpoints` when none of them can be listed.
- With a spec, the MCP tools are added to its endpoints and an MCP server that
  cannot be listed is a warning.
- Each MCP endpoint has an `mcp` object: `kind` (`server` or `tool`),
  `endpoint`, and `server` and `protocol_version` for servers, or `tool`,
  `title`, `read_only` and `may_change_state` for tools. A safe
  (non-destructive) scan lists a tool with `may_change_state` but never calls
  it. A tool's arguments are its `parameters` (location `body`).
- `mcp_endpoints` without `base_url` is a `422` on `body.base_url`; bad
  credentials are a `422` on `body.auth`.
