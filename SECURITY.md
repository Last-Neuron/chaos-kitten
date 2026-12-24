# Security Policy

Chaos Kitten is a security tool, so we hold it to a high bar. Thank you for helping
keep it and its users safe.

## Supported versions

| Version | Supported |
|---------|-----------|
| 1.x (latest minor release) | Yes |
| Older 1.x minor releases | Critical fixes only, at the maintainers' discretion |
| 0.x (pre-1.0) | No |

Fixes are released as a new patch version of the latest minor release (PyPI package,
container image and GitHub Action).

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for security problems.**

Report privately through GitHub's private vulnerability reporting:
**[Report a vulnerability](https://github.com/Last-Neuron/chaos-kitten/security/advisories/new)**
(Security tab > "Report a vulnerability").

Please include:

- the affected version (`chaos-kitten version`) and how you run it (pip, Docker, GitHub Action, dashboard);
- a description of the issue and its impact;
- step-by-step reproduction, ideally a minimal spec/config and the command you ran;
- any suggested fix or mitigation.

What to expect:

- acknowledgement within **72 hours**;
- an initial assessment (severity, affected versions) within **7 days**;
- regular updates until the issue is resolved; a fix target of 90 days or less, sooner
  for critical issues;
- a GitHub Security Advisory (with a CVE where appropriate) when the fix ships, crediting
  you unless you prefer to stay anonymous.

There is no bug bounty.

## Scope

In scope -- vulnerabilities in code shipped by this repository:

- the `chaos-kitten` Python package and CLI (for example: command or code injection from
  a spec, config or HTTP response; path traversal while writing reports; scope or safety
  bypasses that make the scanner contact hosts or send destructive requests it should not;
  credentials leaking into logs, reports or the audit log);
- the local dashboard and its API (`chaos-kitten serve`): authentication/token bypass,
  XSS from scanned content, CSRF, unintended network exposure;
- generated reports (HTML/Markdown/SARIF/JUnit) rendering attacker-controlled content unsafely;
- the MCP server for coding agents (`chaos-kitten mcp`): scanning a target outside the
  allowed hosts, starting destructive checks without `--allow-destructive`, or text from
  a scanned application reaching the agent outside the `untrusted_target_data` fields;
- `chaos-kitten fetch-audit`: reaching an address that is not on the public internet,
  following a redirect to another server, writing or running what it downloaded, or calling
  a skill clean that was not read completely;
- `chaos-kitten smart-audit`: sending a file without the person's agreement, sending a
  credential that a masked form should have caught, a file that gets another file of the
  computer sent, that makes the model's reading run something, that keeps a marked passage out
  of the result without a word, or that removes a finding of the audit;
- the GitHub Action (`action.yml`), the release workflows and the container image
  `ghcr.io/last-neuron/chaos-kitten`.

Out of scope:

- **The Vulnerable Kitten Lab (`examples/demo_api/`) is intentionally vulnerable.** Its
  SQL injection, XSS, BOLA, path traversal, leaked fake credentials and the other
  documented `VULN-*` issues are the benchmark, not bugs. (A way for the lab to escape
  its sandbox or bind to non-loopback interfaces by default *is* in scope.)
- Findings that Chaos Kitten reports about *your* API, and false positives / false
  negatives (use the "False positive / false negative" issue form).
- Fake secrets used as test vectors (JWT attack payloads, fixtures, dashboard mock data).
- Vulnerabilities in third-party dependencies without a demonstrated impact on Chaos
  Kitten (report those upstream; Dependabot tracks them here).
- Issues that require an already-compromised machine, or a user deliberately disabling
  safety settings (for example `--allow-destructive`, `verify_tls: false`, or binding the
  dashboard to a public interface without a token).

## Safe harbor

We consider security research conducted in good faith under this policy to be
authorised, and we will not pursue or support legal action against you for it, as long
as you:

- only test against your own installations of Chaos Kitten and systems you own or are
  explicitly authorised to test;
- avoid privacy violations, data destruction and service degradation;
- give us reasonable time to fix the issue before any public disclosure, and
- do not exploit the issue beyond what is necessary to demonstrate it.

## Using Chaos Kitten responsibly

Chaos Kitten sends attack payloads. Only scan APIs you own or have written permission to
test, prefer staging environments, and keep the safe defaults (strict scope,
non-destructive mode, rate limits) unless you know what you are doing.
