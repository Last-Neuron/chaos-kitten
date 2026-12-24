---
title: Safety and legal
description: Only scan what you are allowed to test. What Chaos Kitten sends, what it stores, and what it never does.
order: 1
---

# Safety and legal

Chaos Kitten sends real attack payloads to real servers. Used against a
system you do not own or have permission to test, that can be illegal in most
countries, and it can cause real damage even when you do have permission.

## Authorized testing only

- Scan only APIs you own, or that you have **written** permission to test.
  Permission from "someone on the team" is not enough for a system that
  belongs to a customer, a vendor or a cloud provider.
- Respect the rules of bug bounty programs and cloud providers. Many forbid
  automated scanning, or limit its rate.
- Scan a staging or test environment with test data. Do not scan production
  unless the owner has agreed to it and you have a way to undo the effects.
- Keep the [audit log](../guides/scope-and-safety.md#the-audit-log) of each
  scan. It records every request sent or blocked, and is your record of what
  you tested and when.

The authors and contributors accept no responsibility for misuse. The
software is provided under the [MIT License](../../LICENSE), without
warranty.

## What a scan can do to the target

Even with the default, non-destructive settings, a scan:

- sends `POST`, `PUT` and `PATCH` requests with attack payloads, which can
  create records, trigger emails or webhooks, and change settings;
- sends thousands of requests (up to the request budget, 10,000 by default),
  at 10 requests per second per host by default;
- logs in with the credentials you give it, possibly many times;
- produces error responses that may page your on-call team or fill logs.

It does not, by default:

- contact any host other than the target (plus hosts you add to
  `safety.allowed_domains`); cloud metadata addresses are always blocked;
- send `DELETE` or `PURGE` requests, method-override tricks, or requests to
  endpoints that look destructive;
- send payloads marked destructive;
- run race-condition tests.

`--allow-destructive` (`safety.destructive_mode: true`) lifts those limits.
Never use it against an environment you cannot rebuild.

See [Scope and safety](../guides/scope-and-safety.md) for the details and the
settings that control them.

## What Chaos Kitten stores and sends

- **Scan data stays on your machine.** Results, evidence and the audit log are
  written to your data directory (`CHAOS_KITTEN_HOME`, or your user data
  directory) with permissions for your user only. There is no telemetry, no
  account and no cloud service.
- **`chaos-kitten fetch-audit`** downloads the skill at the address you give it, and sends
  nothing but that address and its own version. `chaos-kitten audit` uses no network.
- **`chaos-kitten smart-audit`** sends the agent files of a project to the AI model you
  choose. It shows the files, the receiver and an estimate of the cost, and asks first.
  Values that look like credentials are masked.
- **Credentials are redacted** in reports, logs, stored configuration and the
  audit log. Evidence can still contain data the target returned (personal
  data, internal hostnames), so treat reports as confidential.
- **The LLM assistant is off unless you set it up.** It turns on when the `ai`
  extra is installed and `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is set, or when
  you configure `llm.provider`; `--no-llm` keeps it off. When it is on, endpoint
  descriptions, parameter names and redacted request and response excerpts
  are sent to the provider you chose. Use Ollama to keep everything local. See
  [LLM assistant](../guides/llm-assistant.md).

## The demo lab

The Vulnerable Kitten Lab (`chaos-kitten demo`, or `examples/demo_api/`) is
intentionally vulnerable. It binds to `127.0.0.1` by default and listens on
another address only when you set one explicitly (`LAB_HOST`, as the lab
container does). Its injectable queries run on a read-only database and its
file reads come from a small virtual filesystem, but never expose it to a
network you do not control.

## Reporting a vulnerability in Chaos Kitten

Report security problems in Chaos Kitten itself (the scanner, the dashboard,
the reports, the GitHub Action or the container image) privately, as
described in [SECURITY.md](../../SECURITY.md). Do not open a public issue.

Findings about *your* API belong to you and your team. Do not report them to
the Chaos Kitten project.
