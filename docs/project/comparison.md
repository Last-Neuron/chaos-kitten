---
title: Comparison
description: How Chaos Kitten relates to ZAP, Schemathesis, RESTler, Nuclei, Akto, StackHawk and 42Crunch, including where they are the better choice.
order: 3
---

# How Chaos Kitten compares

There is no single best API security tool, and Chaos Kitten does not try to
replace the established ones. This page says where it fits, and where another
tool is the better choice. It describes other projects as fairly as we can;
check their own documentation for current details, and
[open an issue](https://github.com/Last-Neuron/chaos-kitten/issues) if
something here is out of date.

## What Chaos Kitten is for

A spec-driven security scanner for REST and GraphQL APIs, and for the
agent-facing surface next to them (MCP servers and LLM-backed endpoints), that
you run on your own machine, in CI or from a coding agent:

- **No infrastructure.** One `pipx install` or one container. No server,
  database or account. Scan data stays local.
- **Deterministic and offline.** The same spec and config give the same plan.
  The LLM assistant is optional, budgeted and redacted, and works with a
  local Ollama model.
- **Evidence over volume.** Every active check compares with a benign
  baseline response, every finding has a confidence level, and a status code
  alone is never reported above `info`.
- **Authorization checks built in.** Missing authentication, BOLA with two
  identities, administrator functions (BFLA), mass assignment and JWT validation, which map to the top
  entries of the OWASP API Security Top 10 (2023).
- **Safe defaults.** Target-only scope, non-destructive mode, rate limits,
  request and time budgets, and an audit log of every request.
- **CI output.** SARIF with stable fingerprints for GitHub code scanning,
  JUnit, Markdown summaries, `--fail-on` and `--min-confidence`, and a spec
  diff for pull requests.
- **Agent-facing checks in the same scan.** MCP servers (tool poisoning,
  missing authentication, dangerous tools, injection through tool arguments)
  and chat or assistant endpoints (prompt injection, system-prompt leakage),
  mapped to the OWASP Top 10 for LLM Applications 2025. `chaos-kitten mcp`
  lets coding agents run scans themselves. See
  [MCP servers and LLM endpoints](../guides/mcp-and-llm.md).

It is a young project. Its rule set is far smaller than that of mature
scanners, and it has not been battle-tested at the same scale.

## At a glance

| Tool | What it is | Stronger at | Where Chaos Kitten differs |
| --- | --- | --- | --- |
| [ZAP](https://www.zaproxy.org/) | Open-source (Apache-2.0) web application scanner and intercepting proxy, with OpenAPI and GraphQL add-ons and an automation framework. | Breadth of rules, crawling and spidering of web apps, manual testing through the proxy, a large community and a long track record. | API-first: injection points and baselines come from the spec, checks report confidence, and authorization tests with two identities work out of the box. Python, no JVM, one YAML file. |
| [Schemathesis](https://schemathesis.readthedocs.io/) | Open-source (MIT) property-based API testing from OpenAPI and GraphQL schemas, including stateful testing through links. | Finding crashes, schema violations and contract bugs with generated data. A mature CI story. | Looks for vulnerability classes (injection, authorization, CORS, JWT, secrets and data exposure) with remediation, CWE and OWASP mapping. **Complementary:** use Schemathesis for correctness and robustness, Chaos Kitten for security. |
| [RESTler](https://github.com/microsoft/restler-fuzzer) | Open-source (MIT) stateful REST API fuzzer from Microsoft Research that infers producer-consumer dependencies between requests. | Deep stateful request sequences and finding server errors. | Simpler setup, vulnerability-oriented findings with evidence, Postman and GraphQL input, HTML/SARIF/JUnit reports and a dashboard. Chaos Kitten's stateful mode is far shallower. |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Open-source (MIT) template-based scanner with a large community template library and DAST fuzzing templates. | Known CVEs, technology fingerprinting, exposures and misconfigurations across many hosts, speed, community scale. | Spec-aware injection points and benign baselines for custom APIs, authorization checks across identities, and an API-specific report. Not a CVE scanner: use Nuclei for known vulnerabilities in off-the-shelf software. |
| [Akto](https://www.akto.io/) | API security platform with an open-source edition: API inventory from traffic and a large library of YAML tests. | Discovering APIs from live traffic, a big test library, team and enterprise features. | Nothing to deploy or operate: a single CLI with a local dashboard, fully offline, CI-first. No traffic-based discovery. |
| [StackHawk](https://www.stackhawk.com/) | Commercial developer-focused DAST service built on ZAP. | Managed triage and history, enterprise support, broader protocol coverage. | Free and open source, no account or SaaS, results stay on your machine, checks you can read and extend. |
| [42Crunch](https://42crunch.com/) | Commercial API security platform: OpenAPI audit, conformance scanning, API firewall, IDE plugins. | Auditing the quality and security of the spec itself, shift-left IDE integration, runtime protection. | Tests the running API for vulnerabilities with request and response evidence. Free. Does not grade the spec beyond the security changes reported by `chaos-kitten diff`. |

## Choosing

- **You need to test a custom REST or GraphQL API in CI, with low noise and no
  infrastructure:** Chaos Kitten is built for that.
- **You need broad web application coverage, crawling, or a manual testing
  proxy:** use ZAP or Burp Suite.
- **You want to find crashes and contract violations:** use Schemathesis
  (alongside a security scanner).
- **You want deep stateful fuzzing of a REST API:** look at RESTler.
- **You need known-CVE and exposure scanning across many hosts:** use Nuclei.
- **You need API discovery from production traffic or a managed service with
  support:** look at Akto, StackHawk or 42Crunch.
- **You need to red-team a language model itself:** dedicated LLM testing
  tools such as garak or promptfoo run far more attack families against a
  model. Chaos Kitten's prompt-injection check is one deterministic,
  low-noise test of an API endpoint, not a model evaluation.

Using more than one is normal. A common setup is Schemathesis for contract
tests, Chaos Kitten for API security checks in pull requests, and a broader
scanner or a manual review before major releases.

## Limits to keep in mind

See the [roadmap](roadmap.md) for what 1.0 does not do. The ones that matter
most when comparing:

- no out-of-band (callback) detection, so blind SSRF and similar issues are
  missed;
- reflected XSS, and stored XSS only when it shows up on the same resource;
- no browser, so no interactive login flows and no DOM-based checks;
- a small built-in rule set compared with ZAP or Nuclei.
