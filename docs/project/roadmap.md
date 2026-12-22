---
title: Roadmap
description: What Chaos Kitten 1.0 does not do, and the directions being considered after it.
order: 4
---

# Roadmap

This page lists what 1.0 deliberately leaves out, so you can decide whether
Chaos Kitten fits before you rely on it. Items here are directions, not
promises, and there are no dates. If one matters to you, open a
[feature request](https://github.com/Last-Neuron/chaos-kitten/issues/new?template=feature_request.yml)
or join the [discussions](https://github.com/Last-Neuron/chaos-kitten/discussions);
real use cases decide what comes next.

## Not in 1.0

### Detection

- **DOM-based XSS and stored XSS elsewhere.** 1.0 detects reflected XSS in
  HTML responses, and stored XSS when the stored value comes back unencoded
  in an HTML page of the same resource. Stored XSS that surfaces somewhere
  else (an admin page, an email) and DOM XSS need a crawl or a browser.
- **Out-of-band detection.** There is no callback server, so blind SSRF,
  blind XXE and blind command injection are not reported. SSRF is reported
  only when a metadata or internal-service signature shows up in the response.
- **Time-based checks below `high` intensity.** Time-based SQL injection and
  the rate-limit check run only at `--intensity high`.
- **Business logic beyond the built-in checks.** BOLA, BFLA, missing auth, mass
  assignment and (opt-in) race conditions are covered; multi-step workflow
  abuse is not.
- **Spec hygiene audits.** 1.0 tests the running API. It does not grade the
  spec itself (missing security schemes, unauthenticated write operations),
  apart from the security-relevant changes reported by
  [`chaos-kitten diff`](../guides/ci/spec-diff.md).

### Authentication

- **Interactive logins.** OAuth 2.0 authorization code, device code, SAML and
  SSO flows that need a browser are not supported. Use a long-lived test
  token, client credentials, or a request-based `login` flow.
- **JWT checks for every identity type.** The JWT checks run when the default
  identity is a static bearer JWT. Tokens obtained through a login flow are
  not tested.

### Protocols and inputs

- **WebSockets, gRPC, webhooks and GraphQL subscriptions.** 1.0 covers HTTP
  request and response APIs described by OpenAPI, Postman or GraphQL queries
  and mutations, and MCP tools.
- **Traffic-based discovery.** There is no proxy or HAR import to build the
  API surface from recorded traffic. With no spec, Chaos Kitten only probes a
  few well-known spec paths.

### MCP servers and LLM endpoints

- **stdio MCP servers and the older HTTP+SSE transport.** Only Streamable
  HTTP servers reachable over the network are scanned.
- **MCP resources and prompts.** Only tools are listed and tested.
- **Model evaluation.** The prompt-injection check is one deterministic test
  of an endpoint, not a red-team of the model, and its recall on hosted LLMs
  has not been measured. Tool poisoning and system-prompt leak detection are
  pattern-based. See
  [MCP servers and LLM endpoints](../guides/mcp-and-llm.md#known-limits).

### Workflow

- **Suppressing findings.** There is no ignore file and no "accepted risk"
  state. Use `min_confidence`, profile and endpoint exclusions, or filter by
  the stable finding `id`; see [Tuning false positives](../guides/tuning-false-positives.md).
- **Per-check passive toggles.** `scan.passive_checks` turns all passive
  checks on or off together.
- **Resuming an interrupted scan.** Checkpoint and resume (`--resume`) were
  removed in 1.0. A cancelled or interrupted scan keeps its partial results.
- **A remote profile registry.** Profiles load from the package and from
  local directories only.
- **GitLab's security report format.** Use the JUnit report in GitLab merge
  requests; see [GitLab and other CI](../guides/ci/gitlab-and-others.md).

## Directions being considered

- More authorization coverage: property-level checks on responses, and
  administrator functions behind GraphQL and MCP tools.
- An ignore file keyed by finding id, and a comparison between two scans.
- Optional out-of-band detection with a self-hosted callback server.
- More built-in profiles from the community, each with lab coverage in the
  benchmark.

Contributions are welcome. Start with
[CONTRIBUTING.md](../../CONTRIBUTING.md) and
[Writing profiles](../guides/writing-profiles.md).
