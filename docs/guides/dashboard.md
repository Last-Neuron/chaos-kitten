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
- browse the attack profiles.

![A finding open in the scan view: SQL injection in POST /api/login, with the explanation, the evidence that matched and the attack request, its Authorization header redacted.](../assets/dashboard/scan-finding.png)

![The New scan page: the lab as target, its spec loaded from a URL and the endpoint preview, with a summary of the scan settings next to the Launch button.](../assets/dashboard/new-scan.png)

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

The repository's `docker-compose.yaml` has a `dashboard` profile that serves
the dashboard on `127.0.0.1:8484` with a persistent volume:

```bash
docker compose --profile dashboard up -d dashboard
docker compose logs dashboard | grep Dashboard   # the sign-in link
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

## REST API

The dashboard is a client of a small JSON API under `/api/v1`, which you can
also script against. Send `Authorization: Bearer <token>` with every request
(only `/api/v1/health` is open).

| Method and path | Does |
| --- | --- |
| `GET /api/v1/health` | Liveness and version. |
| `GET /api/v1/info` | Version, data directory, whether auth is required, LLM and extras status. |
| `GET /api/v1/scans` | List scans (`status`, `q`, `limit`, `offset`). |
| `POST /api/v1/scans` | Start a scan. Returns `202` with a scan summary. |
| `GET /api/v1/scans/{id}` | Full scan result. |
| `DELETE /api/v1/scans/{id}` | Cancel if running and delete its data. |
| `POST /api/v1/scans/{id}/cancel` | Cancel a running scan. |
| `GET /api/v1/scans/{id}/findings` | Findings (`severity`, `confidence`, `category`, `q`). |
| `GET /api/v1/scans/{id}/findings/{finding id}` | One finding. |
| `GET /api/v1/scans/{id}/events` | Server-sent events: history, then live progress. |
| `GET /api/v1/scans/{id}/report?format=sarif` | Download a report in any format (`&inline=1` shows HTML in the browser). |
| `GET /api/v1/profiles`, `GET /api/v1/profiles/{id}` | Attack profiles. |
| `POST /api/v1/specs/preview` | Parse a spec (or discover one from `base_url`) and list its endpoints without scanning. |
| `GET /api/v1/config/defaults` | Default settings for new scans. |

Errors look like `{"error": {"code": "not_found", "message": "..."}}`.

The event stream sends each event with its sequence number as the SSE `id`.
After a dropped connection, reconnect with `Last-Event-ID: <last id>` (or
`?after=<last id>`) to get only what you missed; the stream ends after the
`scan.finished` event, and answers `204 No Content` when the scan is over and
nothing is left to replay. The dashboard reads the stream with `fetch()` so it
can send the `Authorization` header. The server still accepts the token as
`?token=` on the event stream only, for `EventSource` clients; that is
deprecated, because URLs end up in logs and browser history, and logs a
warning.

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
