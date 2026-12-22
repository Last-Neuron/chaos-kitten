---
title: Reports
description: The HTML, JSON, SARIF, JUnit, Markdown and PDF reports, what each is for, filtering by confidence, curl reproductions and re-rendering old scans.
order: 4
---

# Reports

Every scan can write reports in six formats. Pick them in the config or on the
command line:

```yaml
reporting:
  formats: [html, json, sarif]
  output_dir: ./chaos-kitten-reports
```

```bash
chaos-kitten scan -f html -f sarif -f junit -o ./security-reports
```

Files are named `chaos-kitten-report.<extension>` and written atomically, so a
crashed run never leaves half a file behind.

| Format | File | Use it for |
| --- | --- | --- |
| `html` | `.html` | Reading and sharing. One self-contained file, with its fonts inside. |
| `json` | `.json` | Scripts, dashboards, re-rendering. The full result. |
| `sarif` | `.sarif` | GitHub code scanning and other SARIF viewers. |
| `junit` | `.junit.xml` | Test-report widgets in GitLab, Jenkins, Azure DevOps. |
| `markdown` | `.md` | Pull-request comments and CI job summaries. |
| `pdf` | `.pdf` | Audit evidence. Needs the `pdf` extra. |

`md`, `gfm`, `htm`, `xml`, `junit-xml` and `sarif-json` are accepted as
aliases.

## What goes into a report

```yaml
reporting:
  min_confidence: tentative     # tentative | firm | certain
  include_poc: true             # curl command per finding
  include_exchanges: true       # request/response evidence
```

- Findings below `min_confidence` are left out of every format. CI setups
  often use `firm`.
- Findings are sorted by severity, then confidence.
- With `include_exchanges: false`, reports keep the evidence summary and
  matched strings but drop the raw requests and responses. Use it when
  reports leave your team.

Credentials are always redacted. Attack payloads and response excerpts are
kept, because they are the evidence.

## HTML

A single file with inline CSS and JavaScript and no external requests. It has
a dark and a light theme and contains:

- a summary with the risk score and counts by severity;
- a findings table you can filter by severity, confidence and category, and
  search;
- each finding's description, evidence (attack and baseline exchanges, with
  the matched text highlighted), remediation, references, CWE and OWASP ids,
  and a copyable `curl` command;
- an endpoint coverage table, including skipped endpoints and why;
- scan metadata: target, version, duration, request counts, errors and
  warnings.

All content from the target is escaped. A malicious response cannot run
script in the report.

The **risk score** (0 to 100) is a headline number: the most severe finding,
weighted by confidence, sets up to 70 points, and the number of findings adds
up to 30 with diminishing returns. Ten low findings never outrank one certain
critical.

## JSON

The complete `ScanResult`. Its structure is documented field by field in the
[Report JSON format](../reference/report-json.md) reference.

```bash
jq -r '.findings[] | "\(.severity)\t\(.rule_id)\t\(.endpoint)"' \
  chaos-kitten-reports/chaos-kitten-report.json
```

## SARIF

SARIF 2.1.0 for [GitHub code scanning](ci/github-actions.md) and other tools:

- one rule per rule id, with help text and a `security-severity` score
  (critical 9.5, high 8.0, medium 5.5, low 3.0, info 0.0) so GitHub shows the
  right severity;
- result `level`: `error` for critical and high, `warning` for medium, `note`
  for low and info;
- `precision`: `very-high` for certain, `high` for firm, `medium` for
  tentative;
- the finding id as a partial fingerprint (`chaosKittenFindingId/v1`), so
  GitHub tracks the same issue across runs instead of opening a new alert;
- a location in the spec file when the spec is a local file in your
  repository (so the alert points at the operation's line), plus a logical
  location for the endpoint;
- `automationDetails.id` of the form `chaos-kitten/<host>/<scan id>`.

## JUnit XML

- One test suite per finding category, one test case per finding. Findings of
  `low` severity or worse are failures; `info` findings pass and carry their
  details in the output.
- A `coverage` suite: a passing test for each endpoint without findings, a
  skipped one for each endpoint that was not tested or got no answer on BOLA.
- A `scan` suite whose test fails when the scan was incomplete and errors when
  it failed or was cancelled.

## Markdown

GitHub-flavoured Markdown with a summary table and the findings, kept under
GitHub's 65,536-character comment limit. In GitHub Actions the CLI also
appends a summary to the job summary page.

## PDF

The HTML report in print layout (light theme, every finding expanded). It
needs the `pdf` extra and Pango on the system. The renderer is not allowed to
fetch anything from the network.

## Reproducing a finding with curl

Each finding has a `curl` command built from the request that was actually
sent:

```bash
export CHAOS_TOKEN='your test token'
curl -X GET 'https://staging.example.com/api/search?q=%27' \
  -H "Authorization: Bearer $CHAOS_TOKEN"
```

Credentials are replaced by environment-variable placeholders:
`CHAOS_TOKEN`, `CHAOS_BASIC_AUTH`, `CHAOS_API_KEY`, `CHAOS_PASSWORD`,
`CHAOS_SECRET`, `CHAOS_OTP`, `CHAOS_USERINFO` and `CHAOS_COOKIE_<NAME>` for
session cookies. A request to an MCP server uses `CHAOS_MCP_SESSION` for the
`Mcp-Session-Id` that a fresh `initialize` returns. Set the ones the command
uses.
Bodies use `--data-raw` and `--form-string`, and `--path-as-is` and
`--globoff` are added when needed, so curl sends the payload exactly as the
scanner did and never reads a local file.

## Re-rendering a past scan

Every scan is stored in the scan history. Render it again in another format
without rescanning:

```bash
chaos-kitten scans list
chaos-kitten report <scan-id> -f sarif -f pdf -o ./out
chaos-kitten report ./chaos-kitten-reports/chaos-kitten-report.json -f html
```

`report` accepts a scan id from the history or a JSON report file.
