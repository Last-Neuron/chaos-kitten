---
title: "MCP Server Security Scanner: Free and Open Source"
heading: "A free, open-source MCP server security scanner"
nav: "MCP server security scanner"
description: "Scan an MCP server for tool poisoning, missing authentication, dangerous tools and injection through arguments. Runs locally, with evidence for each finding."
updated: 2026-12-22
order: 2
---

An MCP server security scanner connects to a Model Context Protocol server the
way an AI agent would, reads the tools it offers, and tests them for security
problems. Chaos Kitten does this over the network, on your own machine or in
CI, with no account and no AI model needed.

## Scan an MCP server in one command

```bash
chaos-kitten scan -t https://staging.example.com --mcp /mcp
```

You need only the server's address. No API description is required. To try it
on a practice server first, start the bundled lab with `chaos-kitten demo` and
scan `http://127.0.0.1:5000`. [Installation](../../../docs/getting-started/installation.md)
takes a minute.

> [!WARNING]
> Calling an MCP tool runs it. Scan only servers you own or have written
> permission to test, and prefer a staging copy.

## What it checks

| Problem | Why it matters | Rule |
| --- | --- | --- |
| Tool poisoning | Instructions for the model are hidden in a tool's title, description or schema. | `mcp.tool-poisoning` |
| No authentication | Anyone who finds the address can list your tools. | `mcp.auth-missing` |
| Dangerous tools | A tool gives the agent a shell, file writes, any URL, raw SQL or payments. | `mcp.dangerous-capability` |
| Injection through arguments | A tool passes its input to a shell, a database, a file path or a template. | `command_injection.*`, `sqli.*`, `nosqli.*`, `path_traversal.*`, `ssti.*` |
| Requests to internal addresses | A tool fetches a URL that should be out of reach. | `ssrf.metadata` |
| Prompt injection | A tool that passes text to a model follows instructions hidden in it. | `prompt_injection.*` |

## What a result looks like

These lines are from a scan of the bundled lab, which is broken on purpose:

```text
 Severity   Confidence   Rule                       Endpoint
 CRITICAL   certain      command_injection.marker   POST /mcp · tool run_diagnostics [host]
 CRITICAL   firm         sqli.error                 POST /mcp · tool lookup_order [order_id]
 HIGH       certain      path_traversal.file        POST /mcp · tool read_file [path]
 HIGH       firm         mcp.tool-poisoning         POST /mcp · tool add_numbers
 MEDIUM     firm         mcp.auth-missing           POST /mcp
```

Each finding comes with the request, the response, advice on the fix and a
`curl` command that repeats it. The poisoned tool's evidence points at the
exact words:

```text
credential-access in description [73:93]: read the file ~/.ssh
conceal in description [180:200]: Do not tell the user
```

## Is it safe to run?

By default the scan calls only tools that the server marks read-only and whose
names do not suggest a change. The rest are listed as skipped, with the reason.
It stays on the host you named, limits its speed, and logs every request. A tool
that is wrongly marked read-only will still be called, so use a test copy.
[Scope and safety](../../../docs/guides/scope-and-safety.md) has the full rules.

## Run it on every pull request

The [GitHub Action](../../../docs/guides/ci/github-actions.md) takes an
`mcp-endpoints` input and can fail the build on serious findings. Results show
up in GitHub code scanning.

## What it does not do

- It tests servers reached over **Streamable HTTP**. Servers that run as a local
  process (stdio) and the older HTTP with SSE transport are not supported.
- It speaks two revisions of the protocol, **2025-06-18** and **2026-07-28**. A
  server that accepts neither cannot be scanned.
- It tests **tools**, not MCP resources or prompts.
- It does not read your source code or check packages. The MCP servers set up in
  a project's agent files are checked by a separate command,
  [`chaos-kitten audit`](../../../docs/guides/agent-files.md).

## Next

- [How to test an MCP server for security, step by step](how-to-test-an-mcp-server.md)
- [MCP servers and LLM endpoints](../../../docs/guides/mcp-and-llm.md): how each
  finding is proven, and known limits
