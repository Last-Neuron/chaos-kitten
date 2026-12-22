---
title: Quickstart
description: Start the vulnerable demo lab, scan it with chaos-kitten scan --demo, read the HTML report and open the dashboard.
order: 2
---

# Quickstart

This page scans the **Vulnerable Kitten Lab**, a small, deliberately insecure
API that ships with Chaos Kitten. It takes about five minutes and touches
nothing but your own machine.

You need Chaos Kitten with the `demo` extra (see
[Installation](installation.md)):

```bash
pipx install "chaos-kitten[demo]"
```

## 1. Start the lab

```bash
chaos-kitten demo
```

The lab listens on `http://127.0.0.1:5000` and refuses to bind to other
interfaces unless you insist. Leave it running. It resets its database every
time it starts.

Other ways to run the same lab:

```bash
# from a source checkout
make lab                                   # or: python examples/demo_api/app.py

# with Docker, published on loopback only
docker build -f examples/demo_api/Dockerfile -t vulnerable-kitten-lab .
docker run --rm -p 127.0.0.1:5000:5000 vulnerable-kitten-lab
```

> [!CAUTION]
> The lab is vulnerable by design. Never expose it to a network you do not
> control.

## 2. Scan it

In a second terminal:

```bash
chaos-kitten scan --demo
```

`--demo` is a shortcut for the lab: target `http://127.0.0.1:5000`, the lab's
bundled OpenAPI spec, its two MCP servers (`/mcp` and the authenticated
control `/mcp-secure`), two users (alice as the `default` identity and bob as
`user_b`, so cross-user checks can run), and HTML plus JSON reports. The scan
shows live progress while it runs.

The same scan from a source checkout, with the lab's own config file:

```bash
chaos-kitten scan -c examples/demo_api/chaos-kitten.demo.yaml
```

That config writes to `./chaos-kitten-reports/demo/` instead.

## 3. Read the report

Open `chaos-kitten-reports/chaos-kitten-report.html` in a browser. It is a
single file with no external resources, so you can attach it to a ticket or
send it around.

The lab has twenty-four documented vulnerabilities, labelled `VULN-01` to
`VULN-24` in [`examples/demo_api/README.md`](../../examples/demo_api/README.md).
A default scan finds all but one: VULN-23 (a coupon race) needs
`--race --allow-destructive`. `--stateful` also shows that other users can change
a note, not only read it (VULN-22);
see [Advanced modes](../guides/advanced-modes.md). Our run of the default scan
took 28 seconds and 1,418 requests and reported 27 findings (4 critical, 14
high, 5 medium, 2 low, 2 info). Expect findings such as:

| Lab issue | Rule id | Where |
| --- | --- | --- |
| SQL injection | `sqli.error` | `GET /api/search`, `POST /api/login` |
| Reflected XSS | `xss.reflected` | `GET /api/greet` |
| BOLA | `bola.cross_user` | `GET /api/users/{user_id}`, `GET /api/notes/{note_id}` |
| Administrator function open to every user | `bfla.admin_function` | `GET /api/admin/stats` |
| Missing authentication | `auth.missing` | `GET /api/admin/users` |
| Mass assignment | `mass_assignment.reflected` | `POST /api/register` |
| Path traversal | `path_traversal.file` | `GET /api/files` |
| CORS with credentials | `cors.reflected_origin` | every route |
| Leaked secret, password hashes, stack trace | `secrets.exposed`, `sensitive_data.exposure`, `errors.stack_trace` | various |
| Open redirect | `open_redirect.location` | `GET /api/redirect` |
| Prompt injection, system-prompt leak | `prompt_injection.instruction-override`, `prompt_injection.system-prompt-leak` | `POST /api/assistant/chat` |
| MCP server without authentication | `mcp.auth-missing` | `POST /mcp` |
| Poisoned and dangerous MCP tools | `mcp.tool-poisoning`, `mcp.dangerous-capability` | `POST /mcp · tool add_numbers`, `fetch_url`, `run_diagnostics` |
| Injection through MCP tool arguments | `sqli.error`, `path_traversal.file`, `ssrf.metadata`, `command_injection.marker` | `POST /mcp · tool lookup_order`, `read_file`, `fetch_url`, `run_diagnostics` |

Each finding has a severity, a confidence (`tentative`, `firm` or `certain`),
the request and response that prove it, a remediation note and a `curl`
command that reproduces it. The lab also has *safe* endpoints such as
`/api/safe-search`, the FAQ bot `/api/assistant/faq` and the MCP tool
`get_weather`; a finding there would be a false positive, and the project's
end-to-end benchmark fails if one appears. The destructive MCP tool
`purge_notes` is never called unless you pass `--allow-destructive`.

The JSON report next to it holds the same data for scripts. See
[Reports](../guides/reports.md).

## 4. Open the dashboard

Every scan is also saved to the local scan history. Browse it with the
built-in dashboard:

```bash
chaos-kitten serve
```

Then open the `Dashboard: http://127.0.0.1:8484/#token=…` link it prints (the
token protects the API). From there you can look at
past scans, filter findings, download reports in any format, and start new
scans. See [Dashboard](../guides/dashboard.md).

## Next

- Scan your own API: [Your first real scan](first-scan.md).
- See what each rule means: [Rules reference](../reference/rules.md).
- Stop the lab with Ctrl+C. It leaves nothing behind.
