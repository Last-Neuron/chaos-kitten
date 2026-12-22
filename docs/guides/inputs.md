---
title: Inputs
description: Scan from OpenAPI 2.0/3.0/3.1, Postman collections, GraphQL schemas or MCP servers, how $refs and servers are handled, and how to pick endpoints.
order: 3
---

# Inputs

Chaos Kitten scans what your API description says exists. It does not crawl.
Point `target.spec` (or `--spec`) at a local file or an `http(s)` URL, list
MCP servers in `target.mcp_endpoints` (or `--mcp`), or both:

```yaml
target:
  base_url: https://staging.example.com
  spec: ./openapi.yaml           # or https://staging.example.com/openapi.json
  spec_format: auto              # auto | openapi | postman | graphql
```

## Supported formats

| Format | Versions | Notes |
| --- | --- | --- |
| OpenAPI | 2.0 (Swagger), 3.0, 3.1; JSON or YAML | Swagger 2.0 is converted to 3.x internally. |
| Postman | Collection v2.0 and v2.1 | Optional environment file via `target.postman_environment`. |
| GraphQL | SDL (`.graphql`, `.gql`, `.graphqls`, `.sdl`) or an introspection result (JSON) | Or live introspection with `target.graphql_endpoint`. |
| MCP | Streamable HTTP servers, with the `initialize` handshake or without it (protocol `2026-07-28`) | Listed live with `tools/list`; see [MCP servers](#mcp-servers). |

With `spec_format: auto` the format is detected from the content: an
`openapi`/`swagger` key, then the Postman schema marker, then an introspection
result, then a bare `paths` object, then GraphQL SDL. If detection guesses
wrong, set `spec_format` explicitly.

## OpenAPI

- **Servers.** `target.base_url` decides where requests go (scheme, host and
  port). `servers` (or `basePath` in 2.0) only add a path prefix such as
  `/v1`, and a prefix that is already in `base_url` is not doubled. A
  different host named in `servers` is never contacted.
- **Security.** Each operation's effective `security` decides whether it
  `requires_auth`: `security: []` means public, and an empty requirement `{}`
  in the list means authentication is optional. Several checks depend on this
  flag, so keep it accurate in your spec.
- **Parameters** from the path item and the operation are merged.
- **Request values.** Baselines prefer `const`, `example`, `examples` and
  `default` values from the spec, pick the least privileged `enum` member
  (`user` over `admin`), and otherwise generate a valid value from the
  schema, its format and the field name. `readOnly` properties are left out.
  Good examples give better baselines and fewer false negatives.
- **Methods.** `HEAD`, `OPTIONS` and `TRACE` operations are kept.

### `$ref` resolution

- Local references (`#/components/...`) always resolve.
- File references (`./schemas/user.yaml#/User`) resolve only inside the spec's
  directory (symlinks are followed and checked), and only for `.json`,
  `.yaml` and `.yml` files. Hidden files and directories below it
  (`.secrets/`, `.github/`, `.env.json`) are never read, also not through a
  symlink.
- References to other hosts are **off** by default because fetching them is a
  server-side request on your behalf. Turn them on with
  `target.allow_remote_refs: true`; they are fetched through the same scope
  rules as the scan, up to 32 remote documents.
- Circular references are cut and marked; unresolvable references become
  warnings. Warnings appear in the report and do not stop the scan.

### Limits

Specs are treated as untrusted input. A spec larger than 10 MiB is rejected,
YAML alias bombs are refused (at most 2,000,000 nodes after expansion), and
very deep or very large schemas are truncated with a warning.

## Postman

```yaml
target:
  spec: ./api.postman_collection.json
  postman_environment: ./staging.postman_environment.json
```

- `{{variables}}` are resolved, environment first, then collection.
  Dynamic variables such as `{{$guid}}` get stable stand-in values.
- Auth is inherited request, then folder, then collection. `noauth` means
  public.
- **Credentials in the collection are not used.** `Authorization` and
  `Cookie` headers, secret-looking headers, query parameters and variables are
  dropped. Configure credentials as [identities](authentication.md) instead.
  The scanner still knows those requests need authentication.
- A URL that starts with a variable holding an absolute URL
  (`{{base_url}}/users`) is split into server and path. `:id` segments and
  unresolved `{{var}}` segments become path parameters.
- Raw JSON/XML/text, URL-encoded, form-data (with files), file and GraphQL
  bodies are supported.

## GraphQL

From a schema file:

```yaml
target:
  base_url: https://staging.example.com
  spec: ./schema.graphql
  graphql_endpoint: /graphql      # default
```

Without a spec file, the scan can introspect the endpoint instead (see
[No spec](#no-spec)).

Each root field of `Query` and `Mutation` becomes one test target, sent as a
`POST` to the GraphQL endpoint. Endpoint keys look like
`POST /graphql#query.user` and `POST /graphql#mutation.updateUser`. Every
argument becomes a variable, so it can be attacked like a JSON body field.
The selection set is small: scalar fields only, objects nested at most two
levels.

Subscriptions are listed as warnings and not tested; they need WebSockets.

Mutations change data. Mutations with a destructive verb anywhere in their
name (`deleteUser`, `productDelete`, `orderCancel`; see
[Scope and safety](scope-and-safety.md#what-non-destructive-means)) are
skipped unless destructive mode is on. Other mutations are sent with attack
payloads. Exclude them with `scan.exclude_endpoints`, for example
`"POST /graphql#mutation.sendInvite"`.

## MCP servers

MCP (Model Context Protocol) servers have no spec file: their tools are listed
live. Name the endpoints and the scan asks each one for its tools:

```yaml
target:
  base_url: https://staging.example.com
  mcp_endpoints:
    - /mcp                                    # a path on the target
    - https://tools.staging.example.com/mcp   # or an in-scope URL
```

```bash
chaos-kitten scan -t https://staging.example.com --mcp /mcp
```

`--mcp` is repeatable and replaces `target.mcp_endpoints`. The GitHub Action
takes the same list as `mcp-endpoints`.

- Only the **Streamable HTTP** transport is supported (JSON-RPC over `POST`,
  answered as JSON or Server-Sent Events). stdio servers are not scan
  targets.
- Each tool becomes one test target with the key `POST /mcp#tool.<name>`. Its
  arguments are injection points (`params.arguments.<name>`), with baseline
  values generated from the tool's `inputSchema`. Each server also gets a
  `POST /mcp` entry for server-wide checks.
- Up to 20 endpoints per scan and 500 tools per server.
- In the default safe mode only tools annotated read-only are called. See
  [Scope and safety](scope-and-safety.md#mcp-servers).
- MCP endpoints work with or without a spec. Without one, the scan covers
  the MCP servers only (see [No spec](#no-spec)).

The checks and their limits are described in
[MCP servers and LLM endpoints](mcp-and-llm.md).

## Spec from a URL

A spec URL is downloaded through the scanner's own HTTP client, so the same
scope rules apply. If the spec lives on another host than the API, add that
host to `safety.allowed_domains`.

## No spec

The scan finds its endpoints in this order:

1. `target.spec`, plus GraphQL introspection of `target.graphql_endpoint` when
   that is set and the spec is not a GraphQL schema;
2. GraphQL introspection alone, when only `target.graphql_endpoint` is set;
3. the MCP servers in `target.mcp_endpoints` alone (an MCP-only scan), when
   there is neither a spec nor a GraphQL endpoint;
4. well-known locations on the target: `/openapi.json`, `/openapi.yaml`,
   `/swagger.json`, `/v3/api-docs`, `/swagger/v1/swagger.json`, `/api-docs`,
   `/api/openapi.json` and `/.well-known/openapi.json`, first below the base
   URL's path and then at the host's root.

With a spec or a GraphQL endpoint, the tools of the MCP servers in
`target.mcp_endpoints` are added to what steps 1 and 2 found. With MCP
endpoints and no spec, no spec is looked for: give `--spec` as well to scan
the REST API too.

For example, against the demo lab (which serves `/openapi.yaml`):

```bash
chaos-kitten scan -t http://127.0.0.1:5000 --dry-run
```

```text
> discovery: sniffing out endpoints
  found an API specification at http://127.0.0.1:5000/openapi.yaml
```

If nothing is found, the scan fails with "no API specification found" and a
hint listing the paths it tried. If
introspection is disabled on the server, provide the schema as an SDL file
with `--spec`.

## Choosing endpoints

Limit a scan to part of the API with globs:

```yaml
scan:
  include_endpoints:
    - "GET /api/orders/*"
    - "/api/users/*"          # any method
  exclude_endpoints:
    - "GET /health"
    - "* /internal/*"
```

- `"METHOD /path"` matches the method (case-insensitive, may be a glob) and
  the path template; `"/path"` alone matches any method.
- Paths are matched with and without the server base path, so `/users/*` and
  `/v1/users/*` both work for a `/v1` server.
- A full endpoint key such as `POST /graphql#mutation.updateUser` also works.
- `include_endpoints` empty means everything.

Excluded endpoints appear in the report's coverage table with the reason.
`safety.exclude_paths` is different: it is a hard safety block that applies to
every request, including redirects. See [Scope and safety](scope-and-safety.md).

## Checking what was parsed

Run a dry run and look at the coverage table in the report, or compare two
versions of a spec with `chaos-kitten diff` (see
[Spec diff](ci/spec-diff.md)).
