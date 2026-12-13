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

Open `http://127.0.0.1:8484`. The dashboard and its JavaScript are bundled in
the Python package; nothing is loaded from the internet.

In the dashboard you can:

- list past and running scans, with status, severity counts and duration;
- follow a running scan live, and cancel it;
- filter findings by severity, confidence and category, search them, and read
  the evidence and `curl` reproduction of each one;
- download any report format for any scan;
- start a new scan from a spec URL or pasted spec, with the usual profile,
  intensity, safety and identity options;
- browse the attack profiles.

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Address to bind. |
| `--port` | `8484` | Port. |
| `--token` | `$CHAOS_KITTEN_SERVER_TOKEN` | Require `Authorization: Bearer <token>` on every API call. |
| `--data-dir` | `$CHAOS_KITTEN_HOME`, else the platform user-data directory | Where scans are stored. |
| `--open` / `--no-open` | | Open a browser tab on start. |

## Exposing it beyond your machine

The server can start scans, so anyone who can reach it can make your machine
send attack traffic. By default it binds to `127.0.0.1` only.

- Binding to any other address **requires a token**; `serve` refuses to start
  without one.
- Generate a long random token and pass it through the environment, not the
  command line:

```bash
export CHAOS_KITTEN_SERVER_TOKEN="$(openssl rand -hex 16)"
chaos-kitten serve --host 0.0.0.0
```

- Put it behind TLS (a reverse proxy) if it leaves a trusted network.
- Scans started from the dashboard follow the same scope and safety rules as
  CLI scans. Interactive mode is not available from the server.

## With Docker Compose

The repository's `docker-compose.yaml` has a `dashboard` profile that serves
the dashboard on `127.0.0.1:8484` with a persistent volume:

```bash
export CHAOS_KITTEN_SERVER_TOKEN="$(openssl rand -hex 16)"
docker compose --profile dashboard up
```

It refuses to start without `CHAOS_KITTEN_SERVER_TOKEN`.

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
also script against. With a token set, send `Authorization: Bearer <token>`.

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
| `GET /api/v1/scans/{id}/report?format=sarif` | Download a report in any format. |
| `GET /api/v1/profiles`, `GET /api/v1/profiles/{id}` | Attack profiles. |
| `POST /api/v1/specs/preview` | Parse a spec and list its endpoints without scanning. |
| `GET /api/v1/config/defaults` | Default settings for new scans. |

The event stream also accepts the token as `?token=`, because browsers cannot
set headers on `EventSource`. Errors look like
`{"error": {"code": "not_found", "message": "..."}}`.

Example: start a scan and download its SARIF report.

```bash
api=http://127.0.0.1:8484/api/v1
auth="Authorization: Bearer $CHAOS_KITTEN_SERVER_TOKEN"

id=$(curl -s -H "$auth" -H 'Content-Type: application/json' \
  -d '{"target": "http://127.0.0.1:5000", "spec_url": "http://127.0.0.1:5000/openapi.yaml", "intensity": "low"}' \
  "$api/scans" | jq -r .id)

curl -s -H "$auth" "$api/scans/$id" | jq .status
curl -s -H "$auth" -o report.sarif "$api/scans/$id/report?format=sarif"
```
