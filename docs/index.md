---
title: Chaos Kitten documentation
description: Install Chaos Kitten, scan your first API, MCP server or chat endpoint, run it in CI and tune the results. Guides, reference and project pages.
order: 0
---

# Chaos Kitten documentation

Chaos Kitten is an open-source dynamic security scanner (DAST) for REST and
GraphQL APIs, MCP (Model Context Protocol) servers and LLM-backed endpoints.
You give it an API description (OpenAPI, Postman or GraphQL), MCP endpoints or
both, and a base URL. It sends targeted, non-destructive attack requests, checks the
responses against a baseline, and reports what it found with the evidence:
the request, the response, a confidence level and a `curl` command to
reproduce it.

It knocks things off your API's tables on purpose, so you find out before
someone else does.

What it tests:

- **Injection**: SQL, NoSQL, OS command, server-side template, path traversal,
  XXE, reflected and stored XSS, open redirect, SSRF signatures.
- **Access control and authentication**: missing authentication, BOLA (one
  user reading another user's objects), mass assignment, JWT validation
  weaknesses.
- **Misconfiguration and exposure**: CORS, TRACE/TRACK, missing rate limits,
  security headers, verbose errors, leaked secrets, sensitive fields, cookies.
- **Agentic security**: prompt injection and system-prompt leakage in chat and
  assistant endpoints (OWASP LLM01/LLM07), and MCP servers: missing
  authentication, tool poisoning, dangerous tools, and the injection checks
  above run against every tool argument.

Reports come as HTML, JSON, SARIF (GitHub code scanning), JUnit, Markdown and
PDF. A GitHub Action, a Docker image and a local dashboard are included, and
`chaos-kitten mcp` lets coding agents scan the APIs they build. An optional
LLM assistant can focus a scan and triage findings; scans are deterministic
without it (the prompt-injection checks need no LLM either).

> [!WARNING]
> Only scan APIs you own or have written permission to test. See
> [Safety and legal](project/safety-and-legal.md).

## 60-second quickstart

Install Chaos Kitten with the demo extra, which adds the intentionally
vulnerable lab API:

```bash
pipx install "chaos-kitten[demo]"
```

Start the lab in one terminal. It listens on `http://127.0.0.1:5000` only:

```bash
chaos-kitten demo
```

Scan it from a second terminal:

```bash
chaos-kitten scan --demo
```

Open `chaos-kitten-reports/chaos-kitten-report.html` in your browser. The lab
has twenty-three documented vulnerabilities, from SQL injection to a poisoned
MCP tool, and the report shows which ones were found and how. The
[Quickstart](getting-started/quickstart.md) walks through the same steps in
more detail.

## Where to go next

| If you want to | Read |
| --- | --- |
| Install with pipx, pip, Docker or from source | [Installation](getting-started/installation.md) |
| See a full scan of the lab | [Quickstart](getting-started/quickstart.md) |
| Scan your own API | [Your first real scan](getting-started/first-scan.md) |
| Log in as one or more users | [Authentication](guides/authentication.md) |
| Control what gets touched | [Scope and safety](guides/scope-and-safety.md) |
| Use OpenAPI, Postman, GraphQL or MCP input | [Inputs](guides/inputs.md) |
| Scan MCP servers and LLM/chat endpoints | [MCP servers and LLM endpoints](guides/mcp-and-llm.md) |
| Know which MCP tools a scan may call | [Scope and safety: MCP servers](guides/scope-and-safety.md#mcp-servers) |
| Let a coding agent scan the API it builds | [Coding agents](guides/coding-agents.md) |
| Test in CI that users cannot read each other's data | [BOLA in CI](guides/bola-in-ci.md) |
| Check skills, `AGENTS.md` and MCP configs before an agent loads them | [Agent files](guides/agent-files.md) |
| Read and share results | [Reports](guides/reports.md) |
| Reduce noise | [Tuning false positives](guides/tuning-false-positives.md) |
| Fail builds only on new findings | [Accepted findings](guides/tuning-false-positives.md#accept-findings-fail-only-on-new-ones) |
| Browse scans in a web UI | [Dashboard](guides/dashboard.md) |
| Add the optional LLM assistant | [LLM assistant](guides/llm-assistant.md) |
| Run fuzzing, stateful and race tests | [Advanced modes](guides/advanced-modes.md) |
| Write your own attack profile | [Writing profiles](guides/writing-profiles.md) |
| Run in CI | [GitHub Actions](guides/ci/github-actions.md), [GitLab and others](guides/ci/gitlab-and-others.md), [Spec diff](guides/ci/spec-diff.md) |
| Understand how it works | [Architecture](concepts/architecture.md), [Detection model](concepts/detection-model.md) |
| Look up a config key, rule or exit code | [Configuration](reference/configuration.md), [Rules](reference/rules.md), [CLI](reference/cli.md), [Exit codes](reference/exit-codes.md) |
| Compare with other tools, see what is not in 1.0 | [Comparison](project/comparison.md), [Roadmap](project/roadmap.md) |
| Upgrade from 0.x | [Migrating from 0.x](project/migration-0.x-to-1.0.md) |
| Contribute | [Development](development.md) |
