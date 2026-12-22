---
title: "OWASP Top 10 for Agentic Applications: What to Test"
heading: "OWASP Top 10 for Agentic Applications: what you can test today"
nav: "OWASP agentic Top 10"
description: "All ten OWASP agentic risks (ASI01 to ASI10) in plain words, with how to test each one, and an honest note on which ones a scanner can and cannot check."
updated: 2026-12-22
order: 8
---

The OWASP Top 10 for Agentic Applications 2026 is a list of the ten most
important security risks for AI agents that plan, use tools and act on their own.
OWASP's GenAI Security Project published it in December 2025. The
[official list](https://genai.owasp.org/top-10-for-agentic-applications-2026/) has
the full text of each entry.

The table says what each risk means and what an outside scan of your API and MCP
server can tell you about it. "Partly" means that some causes can be tested and
others need a review.

| Risk | In plain words | Can Chaos Kitten test it? |
| --- | --- | --- |
| ASI01 Agent Goal Hijack | Someone else's text changes what the agent is trying to do. | Partly: direct prompt injection on chat endpoints and tool arguments |
| ASI02 Tool Misuse and Exploitation | The agent uses a real tool in a harmful way. | Partly: flags dangerous tools, tests injection through arguments |
| ASI03 Identity and Privilege Abuse | The agent has, or gains, more access than it should. | Partly: missing authentication, and BOLA on the REST APIs behind it |
| ASI04 Agentic Supply Chain | A tool, server or component you rely on is malicious. | Partly: hidden instructions in MCP tool descriptions |
| ASI05 Unexpected Code Execution | The agent ends up running code that nobody intended. | Partly: command and template injection, tools that offer a shell |
| ASI06 Memory and Context Poisoning | Bad data is stored and trusted later. | No |
| ASI07 Insecure Inter-Agent Communication | Agents trust messages they should verify. | No |
| ASI08 Cascading Failures | One mistake spreads through connected agents. | No |
| ASI09 Human-Agent Trust Exploitation | People approve what an agent says without checking. | No |
| ASI10 Rogue Agents | An agent acts outside its purpose. | No |

This mapping is ours. OWASP has not reviewed or endorsed it, and a clean scan does
not mean that an app complies with the list.

## Test the parts you can

Scan the MCP server and the API behind it together:

```bash
chaos-kitten scan -t https://staging.example.com -s openapi.yaml --mcp /mcp
```

Use staging, and only systems you own or have written permission to test. Reports
carry the OWASP API Security, LLM Applications and web Top 10 ids. They do not
carry ASI ids.

## Review the parts you cannot

- **Memory (ASI06):** Who can write to what the agent remembers? Can you see and
  delete entries?
- **Agent to agent (ASI07):** Are messages authenticated? Does a request from
  another agent get the same checks as one from a stranger?
- **Failures that spread (ASI08):** Is there a spending limit, a call limit and a
  way to stop everything?
- **Human trust (ASI09):** Does the approval screen show the exact action and
  amount, or only the agent's summary?
- **Rogue behaviour (ASI10):** Are actions logged somewhere the agent cannot
  change? Who gets the alert?

## Next

- [How to test an MCP server](how-to-test-an-mcp-server.md)
- [Prompt injection testing](prompt-injection-testing.md)
- [Are AI agents safe?](are-ai-agents-safe.md)
