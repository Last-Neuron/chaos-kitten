---
title: "Open-Source API Security Testing Tool: REST and GraphQL"
heading: "API security testing with a free, open-source tool"
nav: "API security testing"
description: "What API security testing covers, a checklist based on the OWASP API Top 10, and how to scan a REST or GraphQL API from your terminal or CI for free."
updated: 2026-12-22
order: 6
---

API security testing sends real requests to a running API to find flaws that an
attacker could use, such as missing authorization, injection and leaked data. It
is different from functional testing, which checks that correct requests work.
Security testing checks that wrong ones fail.

## Try it on a practice API

Chaos Kitten ships with a small, broken-on-purpose API. Nothing leaves your
computer:

```bash
chaos-kitten demo          # terminal 1: the practice API
chaos-kitten scan --demo   # terminal 2: scan it
```

The scan takes about half a minute and writes one HTML report with the evidence
for each finding. See the [Quickstart](../../../docs/getting-started/quickstart.md).

## Scan your own API

```bash
chaos-kitten init --yes --target https://staging.example.com --spec ./openapi.yaml
chaos-kitten scan --dry-run   # shows the plan, sends no attacks
chaos-kitten scan
```

It reads OpenAPI 2.0, 3.0 and 3.1, Postman collections and GraphQL schemas, so it
knows your endpoints and what a valid request looks like.

> [!IMPORTANT]
> Test only APIs you own or have written permission to test. Use staging: attack
> payloads are sent with `POST`, `PUT` and `PATCH` and can create odd records.

## API security testing checklist

Based on the OWASP API Security Top 10 (2023):

| Risk | What to test | Chaos Kitten |
| --- | --- | --- |
| API1 Object level authorization | Can user B read user A's record? | Yes, with two users |
| API2 Authentication | Do endpoints work without a token, or with a forged one? | Yes |
| API3 Property level authorization | Can a user set `is_admin`, or see hidden fields? | Yes |
| API4 Resource consumption | Is there a rate limit on login? | Partly, at high intensity |
| API5 Function level authorization | Can an ordinary user call admin functions? | Not for REST, test by hand |
| API6 Sensitive business flows | Can a coupon be used twice at once? | Opt-in race test |
| API7 Server-side request forgery | Can the API be made to call internal addresses? | Partly, no callback detection |
| API8 Security misconfiguration | CORS, headers, verbose errors, injection | Yes |
| API9 Inventory | Are old versions still online? | No |
| API10 Unsafe use of other APIs | Do you trust third-party data too much? | No |

## Put it in CI

The [GitHub Action](../../../docs/guides/ci/github-actions.md) scans on each pull
request, writes results to GitHub code scanning and can fail the build on high
and critical findings. There are recipes for
[GitLab, Jenkins and Azure](../../../docs/guides/ci/gitlab-and-others.md) too.

## Which tool should you use?

- **Chaos Kitten** for security checks of your own API and its MCP and chat
  endpoints, from its description.
- **ZAP or Burp Suite** for whole web apps, crawling and manual testing.
- **Schemathesis** for crashes and broken contracts.
- **Nuclei** for known vulnerabilities in software that you run.

Many teams use more than one. The
[comparison](../../../docs/project/comparison.md) says where each is the better
choice. No scanner replaces a skilled tester for business logic.
