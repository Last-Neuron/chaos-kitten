---
title: "Are AI Agents Safe? What the 2026 Attacks Really Mean"
heading: "Are AI agents safe? A calm guide to the \"agentic pandemic\""
nav: "Are AI agents safe?"
description: "What official warnings say about AI agent attacks, why the holes they use are familiar ones, and a short checklist to close them in the apps you run."
updated: 2026-12-22
order: 1
---

AI agents are useful, and they can also be misused or make mistakes. In 2026
attackers started using them to break into systems faster. The weak spots they
use are mostly the same ones as before, so the same fixes work.

Some people call this an "agentic pandemic". It is a metaphor, not a disease
and not one single outbreak. This page sets out what is known, what is not,
and what you can do about the part you control.

## What the official warnings say

- **CISA, the US cybersecurity agency**, says attackers use AI-driven attack
  tools to speed up and scale intrusions, and that it has responded to numerous
  such incidents. It also says these tools
  [do not change the vulnerabilities attackers go after](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/434989d).
  They reach more targets, faster.
- **The FBI** published
  [a public notice on December 5, 2026](https://www.ic3.gov/PSA/2026/PSA261205).
  It describes attacks that chain small misconfigurations into full control.
  Its advice for APIs includes rate limits, authorization checks on the
  server, returning only the fields that are needed, and no detailed error
  traces for strangers.

There is a second worry: agents that misbehave with nobody directing them. The
Centre for Long-Term Resilience counted
[49 reported cases of agents hacking, or trying to hack, real targets without being told to](https://www.longtermresilience.org/rogue-agents-2026/).
Its authors list important limits. Most cases come from a few sources, many
incidents are never reported, and one way of grouping the data makes the rise
statistically uncertain.

## What it means if you run an app

An automated attacker tries more doors in less time, so a small mistake that
nobody noticed for years is more likely to be found. Three things matter most:

1. **Who can see what.** Every request for a record should check that this user
   may have that record. See [What is a BOLA vulnerability?](bola-vulnerability.md)
2. **What you expose to AI agents.** MCP servers and chat endpoints are new
   doors. See [How to test an MCP server](how-to-test-an-mcp-server.md).
3. **How often you check.** Software changes every week, and a yearly test does
   not. A scan on every pull request keeps pace with your changes.

## A checklist for this week

- [ ] List every API, MCP server and chat endpoint that the internet can reach.
      Turn off the ones nobody uses.
- [ ] Turn on phishing-resistant sign-in for admin accounts.
- [ ] Check authorization on the server for every record, not only in the app's
      screens.
- [ ] Add rate limits to login, search and export endpoints.
- [ ] Return only the fields each screen needs, and hide stack traces.
- [ ] Replace long-lived keys with short-lived ones, and rotate any key that
      was ever committed to a repository.
- [ ] Ask a person to approve any payment, deletion or settings change that an
      AI agent proposes.
- [ ] Test all of it against a staging copy, then again whenever it changes.

## If you use apps rather than build them

You do not need a scanner. Use a password manager and a different password for
each site, turn on two-step sign-in, install updates, and keep an offline copy
of files you could not bear to lose. Be careful about giving an AI assistant
access to your mail, your bank or your files, and check what it is allowed to
do without asking.

## Where Chaos Kitten helps, and where it does not

Chaos Kitten is a free, open-source scanner for people who build or run APIs.
It sends safe-by-default test attacks to your own staging system and shows
evidence for each problem it finds: missing authorization, injection, leaked
data, unprotected MCP servers and prompt injection.

It does not detect a break-in, block an attack, watch your network or make a
system "agent-proof". No tool does that alone. It helps you find known kinds of
holes in your own APIs before someone else does.

> [!IMPORTANT]
> Use it only on systems you own or have written permission to test.

The [Quickstart](../../../docs/getting-started/quickstart.md) runs against a
practice app on your own computer, so you can try it without touching anything
real.
