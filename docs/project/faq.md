---
title: FAQ
description: Is it safe to run, does it need an AI key, can it test MCP servers and GraphQL, and other short answers about the Chaos Kitten security scanner.
order: 2
---

# Frequently asked questions

## Is it safe to run against my API?

Against a staging or test environment you own: yes, with the defaults. Scope
is limited to the target host, `DELETE` and destructive payloads are blocked,
the fuzz, stateful and mass-assignment tests update only objects the scan
created, and requests are rate limited and capped. But a scan still sends `POST`,
`PUT` and `PATCH` requests with attack payloads, which can create data and
trigger side effects. Read [Scope and safety](../guides/scope-and-safety.md)
and [Safety and legal](safety-and-legal.md) first. Do not scan production or
systems you are not allowed to test.

## Do I need an OpenAI or Anthropic key?

No. Every check runs without an LLM, including the prompt-injection checks,
and a scan needs no network beyond the target. The optional assistant can focus a scan on a goal, suggest extra
payloads and review findings. See [LLM assistant](../guides/llm-assistant.md).

## Is my data sent anywhere?

No, unless the LLM assistant runs with a hosted provider. It does when the
`ai` extra is installed and `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is set;
`--no-llm` turns it off. There is no telemetry and no account. Scans, reports and the audit log stay in your data
directory and output folder.

## What do I need to scan an API?

A base URL and, ideally, an API description: OpenAPI 2.0 or 3.x, a Postman
collection, or a GraphQL schema (SDL or introspection). MCP servers need only
their path (`--mcp /mcp`). Without a spec or MCP endpoints, Chaos Kitten tries
a few well-known spec paths such as `/openapi.json`. See
[Inputs](../guides/inputs.md).

## Can it test MCP servers and LLM endpoints?

Yes. It lists an MCP server's tools and checks them for tool poisoning,
missing authentication and dangerous capabilities, and sends the injection
checks through tool arguments (in safe mode only to tools annotated
read-only). Chat-like endpoints get prompt-injection and system-prompt-leak
checks. It does not red-team a model. See
[MCP servers and LLM endpoints](../guides/mcp-and-llm.md).

## Can my coding agent run it?

Yes. `chaos-kitten mcp` is an MCP server for Claude Code, Cursor, VS Code and
other MCP clients. By default it scans only loopback and private targets. See
[Coding agents](../guides/coding-agents.md).

## Why did a scan find nothing?

In order of likelihood:

- the endpoints need authentication and no identity is configured, or the
  token expired (look for the warning that secured endpoints answered 401 or
  403);
- the base URL or the spec's `servers` entry points at the wrong place, so
  baselines failed (check the coverage table in the report);
- `scan.include_endpoints`, `exclude_endpoints` or `safety.exclude_paths`
  removed the endpoints you care about;
- the request budget or time limit ended the scan early (status
  `incomplete`);
- findings exist but are below `reporting.min_confidence`.

`chaos-kitten scan --dry-run` shows what would be sent without sending it.

## Why is a finding marked tentative?

`tentative` means a heuristic signal that needs a human look, such as a
credential-shaped string in a response or a burst that was never rate
limited. `firm` and `certain` findings have stronger evidence. See
[Detection model](../concepts/detection-model.md#confidence) and
[Tuning false positives](../guides/tuning-false-positives.md).

## How do I test authorization between users?

Configure two identities, `default` and `user_b`, for two ordinary users. The
BOLA check then finds objects of the first user and fetches them as the second
user. An endpoint it could not test is reported, not passed over. See
[Authentication](../guides/authentication.md).

## Can it log in with a username and password, or MFA?

Yes, with a request-based `login` identity that posts credentials, extracts a
token from the response, and optionally submits a TOTP code
(`pip install "chaos-kitten[mfa]"`). Interactive browser logins (OAuth
authorization code, SSO) are not supported.

## Does it support GraphQL?

Yes: queries and mutations from an SDL file or from introspection, with
variables as injection points. Subscriptions are not tested.

## How long does a scan take?

It depends on the number of endpoints and parameters, the intensity, and the
rate limit (10 requests per second per host by default). The progress display
and the dashboard show the request count against the budget. For CI, set
`safety.max_duration` and `safety.max_requests` to fit your pipeline.

## How do I fail a CI job only on serious findings?

`--fail-on high` (the GitHub Action's default) exits with code 1 when any
finding is high or critical. Add `--min-confidence firm` to ignore tentative
findings. See [Exit codes](../reference/exit-codes.md).

## Can I add my own checks?

Yes. Write a YAML profile with payloads and matchers, or tune a built-in
check with options. See [Writing profiles](../guides/writing-profiles.md).

## Does it replace a penetration test?

No. It automates a set of well-defined checks with good evidence. A human
tester finds business logic flaws, chained issues and context-specific
problems that no generic scanner sees.

## Is the same finding stable between scans?

Yes. A finding's `id` is a fingerprint of its rule, method, path and
parameter (location and name), so the same issue keeps the same id. GitHub code scanning uses it
to track alerts across runs.

## Which Python versions and platforms are supported?

Python 3.10 or newer, on Linux, macOS and Windows. The container image runs
anywhere Docker does. See [Installation](../getting-started/installation.md).

## Where do I ask questions or report bugs?

Questions and ideas go to
[GitHub Discussions](https://github.com/Last-Neuron/chaos-kitten/discussions),
bugs and false positives to
[GitHub Issues](https://github.com/Last-Neuron/chaos-kitten/issues/new/choose).
Security problems in Chaos Kitten itself go through [SECURITY.md](../../SECURITY.md).
