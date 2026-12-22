---
title: Scope and safety
description: What Chaos Kitten will and will not touch, how to widen or narrow the scope, the non-destructive default, MCP tool calls, budgets, rate limits and dry runs.
order: 2
---

# Scope and safety

A security scanner sends hostile input on purpose. Chaos Kitten's safety
controls decide where that input goes and how much of it. They apply to every
request: attack requests, baselines, login requests, spec and `$ref`
downloads, and each hop of a redirect.

> [!WARNING]
> Scan only systems you own or have written permission to test, and prefer a
> staging environment with test data. The non-destructive default is a guard
> rail, not a guarantee: see [What non-destructive means](#what-non-destructive-means).

## Scope: which hosts

The target host from `target.base_url` is always in scope, on its own port and
on ports 80 and 443. Nothing else is, until you list it in
`safety.allowed_domains`:

```yaml
safety:
  allowed_domains:
    - auth.staging.example.com      # exact host, any port
    - api.staging.example.com:8443  # host and port
    - "*.staging.example.com"       # subdomains only, not the apex
    - 10.20.0.0/16                  # IP or CIDR range
```

A URL such as `https://api.example.com/v1` is accepted and reduced to its
host. `*` allows every host and prints a warning; avoid it.

Other rules:

- Only `http` and `https` URLs are ever sent.
- Other ports on the target host must be listed explicitly. This stops a
  hostile server from redirecting the scanner to, say, `localhost:6379`.
- **Cloud metadata endpoints are always blocked** (`169.254.0.0/16`,
  `metadata.google.internal`, `100.100.100.200`, the AWS IPv6 endpoint and
  others), unless the exact address is the target or is listed verbatim. A
  wildcard or CIDR entry does not unblock them. Obfuscated spellings such as
  `0xa9fea9fe` or IPv4-in-IPv6 are normalised first.
- Out-of-scope requests are not sent. They are counted as blocked
  (`stats.requests_blocked`) and recorded in the audit log.

Known limitation: scope works on host names, not resolved IP addresses. A
name inside an allowed wildcard that resolves to a metadata address (DNS
rebinding) is not detected.

Spec downloads by the dashboard server (spec preview and spec discovery) and by
`chaos-kitten diff` go further: they check the resolved addresses at connect
time and on every redirect hop. A host name that resolves to a cloud-metadata
or link-local address (169.254.0.0/16, fe80::/10, 100.100.100.200,
fd00:ec2::254 and similar) is refused. Loopback and private addresses stay
allowed. The limitation above still applies to scan traffic.

## Paths you never want touched

`safety.exclude_paths` takes glob patterns. Matching requests are never sent:

```yaml
safety:
  exclude_paths:
    - /logout
    - /api/*/billing/*
    - "*/delete*"
```

- Matching is case-insensitive, and `*` also matches `/`.
- A pattern that does not start with `/` or `*` gets a leading `/`.
- The path is also checked after percent-decoding and after removing `../`
  segments, so `/api/../LOG%4fUT` still matches `/logout`.
- Redirect targets are checked too.
- Login and OAuth2 token requests are checked too. A login to an excluded
  path is not sent: the identity fails to log in and the scan stops with an
  authentication error.

To skip endpoints for testing reasons rather than safety reasons, use
`scan.exclude_endpoints` (`"GET /health"`) instead.

## What non-destructive means

With `safety.destructive_mode: false` (the default), Chaos Kitten blocks:

- `DELETE` and `PURGE` requests. The executor refuses them, whatever check
  or phase built them.
- Method overrides to `DELETE` or `PURGE`, in any carrier: the
  `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override` headers,
  and a `_method`, `_HttpMethod` or `X-HTTP-Method-Override` parameter in the
  query, a form or multipart field, or a JSON or GraphQL body. The headers and
  query are checked again on the request as sent, after `target.headers` and
  the identity's credentials are added. A config whose credential (an
  `api_key`, a cookie or a login `header_name`) is named like an override, or
  whose `target.headers` override the method to `DELETE` or `PURGE`, is
  rejected when it is loaded.
- Login and token requests that break these rules: a `DELETE` or `PURGE`
  login, a method override to them, or a login body that is an MCP
  `tools/call` (no tool is known to be read-only before the scan starts). The
  identity fails to log in and the scan stops with an authentication error.
- Operations that look destructive, even with a harmless body (see the list
  below). They get no request at all, not even the benign baseline, and the
  coverage table shows why.
- Profile payloads marked `destructive: true`. They are removed before the
  checks run, and a profile whose payloads are all destructive is skipped (see
  [Writing profiles](writing-profiles.md#payloads)).
- MCP tool calls, except to tools that are read-only (see
  [MCP servers](#mcp-servers)).
- Replays of writes by other users: the BOLA and BFLA checks only replay
  `GET`-like operations and never send a `POST`, `PUT` or `PATCH` as `user_b` or to a
  neighbouring id.
- The race phase (`--race`) and the `DELETE` steps of the stateful phase.
- Updates to objects the scan did not create, from the stateful phase, the
  fuzz phase and the mass-assignment check. They send `PUT` and `PATCH` (for
  mass assignment also `POST /items/{id}`) only to resources the scan created
  itself through the collection's `POST`. Without such a `POST` they skip the
  operation, and the coverage notes say so. Fuzzing also skips GraphQL
  mutations that change existing data, and the operations listed below.

An operation looks destructive when the name says so. The check is on whole
words of the `operationId`, the path segments, an AIP `:verb` suffix or an RPC
discriminator (`?Action=TerminateInstances`), so `POST /users/{id}/delete`,
`POST /api/deleteUser`, `POST /v1/{name}:purge` and the GraphQL mutation
`productDelete` match, while `GET /deleted-items` does not. The words are
verbs such as `delete`, `remove`, `destroy`, `purge`, `drop`, `wipe`,
`truncate`, `revoke`, `cancel`, `refund`, `terminate`, `disable`, `reset`,
`restore`, `archive`, `unsubscribe` and `logout` (56 in all, plus two-word
spellings such as `power-off` and `sign-out`). For `GET` requests only the
verb position (the first word of the `operationId` or the last path segment)
counts, with a shorter list of unambiguous verbs: `GET /users/{id}/delete`
and `GET /logout` match, `GET /users/{id}/archive` does not.

Non-destructive mode does **not** stop writes. With it on, the scan still:

- sends one benign `POST`, `PUT` or `PATCH` per write operation as its
  baseline, with example values from the spec. That creates records, and on
  an update operation it changes the object whose id is the spec's example
  (or a generated one);
- sends injection and XSS payloads in the bodies, query strings and path
  parameters of those operations, including `PUT` and `PATCH` to the
  existing object at the spec's example id. If your API stores them, records
  end up with odd values such as `"><svg onload=ck…>` or `{{7*1337}}`;
- adds privileged fields (`role: admin`, `is_admin: true`, ...) to create
  bodies for the mass-assignment check, so an account it registers can really
  get the field. Update bodies get them only on an object the scan created
  first;
- replays write baselines without credentials for the missing-auth check, and
  with `--fuzz` sends invalid values to create operations and to updates of
  objects the scan created;
- treats only `PUT` and `PATCH` (and, for mass assignment, `POST /items/{id}`)
  as updates. A `POST` to an action or sub-resource of an existing object,
  such as `POST /things/{id}/approve` or `POST /users/{id}/roles`, is still
  fuzzed and still gets the privileged fields;
- triggers whatever your API does on a write: emails, webhooks, payments,
  jobs. Names cannot tell the scanner that `POST /orders` charges a card.

Detection of destructive operations is name-based. An operation that deletes
data without saying so in its name is not caught. Scan a staging environment
with test accounts and data you can reset, and list anything with side
effects outside the API in `exclude_paths`.

`destructive_mode: true` (or `--allow-destructive`) lifts all of the above
blocks except `exclude_paths` and scope: `DELETE` is sent, destructive-looking
operations are tested, the race phase and the read-after-delete steps of the
stateful phase run, and the scan may call MCP tools that may change state.
Never turn it on against production.

## MCP servers

`--mcp /mcp` (repeatable) or `target.mcp_endpoints` adds Streamable HTTP MCP
servers to a scan, with or without a spec:

```yaml
target:
  base_url: http://127.0.0.1:8000
  mcp_endpoints:
    - /mcp                                  # a path on the target
    - https://tools.staging.example.com/mcp # an absolute URL: must be in scope
safety:
  allowed_domains: [tools.staging.example.com]
```

An absolute URL whose host is not in scope is a configuration error, not a
silently skipped endpoint. At most 20 endpoints; paths start with a single
`/`, and fragments, braces, backslashes and whitespace are rejected.

All MCP traffic goes through the same executor as REST traffic, so scope,
`exclude_paths`, the request budget, rate limits, redaction and the audit log
apply to it. The handshake (`initialize`, `notifications/initialized`, or
`server/discover`) and `tools/list` count against the budget like any request.
`Mcp-Session-Id` values are redacted in reports and the audit log, and a PoC
shows them as `$CHAOS_MCP_SESSION`.

Calling a tool can do anything the tool does, so in safe mode
(`destructive_mode: false`, the default) the scanner calls a tool only when
all of these hold:

- the server lists it with `readOnlyHint: true` (MCP's default is "may
  write", so a tool without annotations is not called);
- it is not marked `destructiveHint: true`;
- its name and title contain no state-changing verb (`delete`, `remove`,
  `purge`, `drop`, `cancel`, `refund`, `revoke`, `disable`, `reset`, ... the
  same list as for REST operations), because annotations are hints written by
  the server;
- it was registered for the exact endpoint the request goes to: same scheme,
  host, effective port and path. A tool that is read-only on one server never
  makes a tool with the same name on another server, or on another path of
  the same host, callable.

Everything else fails closed:

- other tools are listed in the coverage table with the reason
  `mcp tool may change state; use --allow-destructive` and get no attack
  cases;
- the executor refuses any `tools/call` (also inside a JSON-RPC batch or a
  raw body) whose tool is not registered read-only for that endpoint, and a
  body that mentions `tools/call` but cannot be parsed. A tool listed both
  ways (read-only and not) on one endpoint stays refused;
- a redirect that re-sends the body (307, 308, or a 301/302 of anything but
  `POST`) is checked again against its new URL, so it cannot carry a tool
  call to a server where the tool was never registered;
- `initialize`, `notifications/initialized`, `server/discover` and
  `tools/list` are never blocked by this rule (the other safety rules still apply).

The tools the scan may call get injection payloads in their arguments only
(`params.arguments.*`); the payloads are the same non-destructive ones as for
REST bodies, and the prompt-injection payloads only ask for text. The MCP
checks themselves (`mcp.auth-missing`, `mcp.tool-poisoning`,
`mcp.dangerous-capability`) never call a tool: they read `initialize` and
`tools/list`, the first once without credentials.

With `destructive_mode: true` (or `--allow-destructive`) every listed tool can
be called, including the ones named like a state change. Point such a scan at
a server whose data you can throw away.

## Budgets and time limits

```yaml
safety:
  max_requests: 10000      # default; null removes the cap
  max_duration: 1800       # seconds; default: no limit
```

`max_requests` counts every request that goes on the wire, including retries,
redirect hops and login requests. When the budget or the time runs out, the
scan stops cleanly, writes its reports and ends with status `incomplete`
(exit code `3`), listing what it did not get to.

## Rate limits and concurrency

```yaml
executor:
  rate_limit: 10           # requests per second, per host
  burst: 10
  max_concurrency: 5       # requests in flight overall
  per_host_concurrency: 5
```

- Requests to one host share a fair token bucket.
- On `429` or `503` the whole host is paused, honouring `Retry-After` up to
  `executor.retry.max_retry_after` (120 seconds by default). A longer
  `Retry-After` is not slept; the request gives up and the host pauses for the
  maximum instead.
- `429`/`503` are retried for any method, `502`/`504` only for idempotent
  methods. Timeouts are never retried.

Be gentle with shared environments: `--rate-limit 2 --concurrency 2` is a
reasonable start.

## Dry runs

```bash
chaos-kitten scan --dry-run
```

or `safety.dry_run: true`. Every attack request is built, checked against
scope and safety, and recorded in the audit log, but none is sent and no
identity logs in. The one exception is the spec itself: a spec given as a URL,
or found by probing well-known paths when there is no `target.spec`, is still
downloaded with a `GET`. MCP servers are not contacted, so a dry run cannot
list their tools. Use it to review a new config.

## Proxies and TLS

Send traffic through an intercepting proxy such as Burp Suite or ZAP to watch
or replay it:

```yaml
executor:
  proxy: http://127.0.0.1:8080
  ca_bundle: ./proxy-ca.pem   # trust the proxy's CA
```

`--proxy` sets the same from the command line. `executor.verify_tls: false`
(or `--insecure`) turns off certificate checks; prefer `ca_bundle`.

## The audit log

Every scan records each request it sent or refused in `audit.jsonl` in its
scan directory (`<data dir>/scans/<scan id>/`): time, identity, method, URL,
status, timing, sizes and the reason a request was blocked. Bodies are not
logged and credentials are redacted. The file is created readable by your
user only. Keep it as a record of what you tested and when.

## Defaults at a glance

| Setting | Default |
| --- | --- |
| Hosts | target host only (its port, 80 and 443) |
| Cloud metadata | always blocked |
| `DELETE`, `PURGE`, destructive-looking endpoints | blocked |
| MCP tool calls | read-only tools of the scanned endpoint only |
| `POST`, `PUT`, `PATCH` | sent |
| Request budget | 10,000 |
| Time limit | none |
| Rate | 10 requests/second per host, 5 in flight |
| Redirects | not followed |
| TLS verification | on |
