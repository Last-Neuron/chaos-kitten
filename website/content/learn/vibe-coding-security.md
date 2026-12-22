---
title: "Vibe Coding Security: Check Your App Before You Ship"
heading: "Vibe coding security: check the app your AI wrote"
nav: "Vibe coding security"
description: "The security mistakes to look for in AI-written apps, a short check before launch, and how to let your coding agent scan its own API and fix what it finds."
updated: 2026-12-22
order: 7
---

Vibe coding security means checking the app that an AI assistant wrote for you
before strangers use it. The code often works on the first try, and working is
not the same as safe. Assistants build what you describe, and few people think
to describe who should *not* see a record.

## What to look for

- **Records without an owner check.** Any signed-in user can open any order by
  changing its number. This is [BOLA](bola-vulnerability.md).
- **Checks only in the browser.** The admin button is hidden, but the admin API
  still answers.
- **Queries built from text.** User input lands inside SQL or a shell command.
- **Too much in the response.** The screen shows a name, and the API also sends
  the password hash.
- **Open debug and test endpoints** that nobody removed.
- **Keys in the wrong place**, such as a secret key inside the web page.

## A short check before launch

1. Make two test accounts. Try to open account A's data while signed in as B.
2. Sign out and call your API directly. Private endpoints should refuse.
3. Search the page source and the repository for keys. Rotate any that you find.
4. Run a scan against a staging copy:

```bash
chaos-kitten init --yes --target https://staging.example.com --spec ./openapi.yaml
chaos-kitten scan
```

If your framework publishes an OpenAPI file, as FastAPI does at `/openapi.json`,
use that address for `--spec`. If not, ask your assistant to write one.

## Let the agent check its own work

Chaos Kitten is also an MCP server, so Claude Code, Cursor, VS Code and similar
tools can run it, read the findings, fix the code and scan again:

```bash
claude mcp add chaos-kitten -- chaos-kitten mcp
```

By default an agent can scan only your own machine and private network addresses.
You add any other host yourself, on the command line, and the agent cannot change
that. [Coding agents](../../../docs/guides/coding-agents.md) has the setup for
each editor.

Then block mistakes that slip through: the
[GitHub Action](../../../docs/guides/ci/github-actions.md) checks each pull
request, whoever or whatever wrote it.

## What the scan cannot see

It tests a running API from outside. It does not read your source code, inspect
your database rules, check packages for known flaws, or look for keys in your web
page. Pair it with secret scanning and dependency alerts, which GitHub offers.
If the app handles health, money or children's data, have a person review it too.
