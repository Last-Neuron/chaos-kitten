---
title: GitHub Actions
description: Run Chaos Kitten in a GitHub workflow, send findings to code scanning and fail the job on a severity threshold.
order: 1
---

# GitHub Actions

The repository is a composite action. It installs Chaos Kitten into an
isolated virtual environment, scans your API (and its MCP servers, if you list
them), uploads SARIF to GitHub code scanning, uploads the reports as an
artifact, writes a job summary, and then fails the step if a finding reaches
`fail-on`.

> [!WARNING]
> Point the action at a staging or test deployment you are allowed to test,
> never at production by default. See [Safety and legal](../../project/safety-and-legal.md).

## Minimal workflow

```yaml
# .github/workflows/api-security.yml
name: API security scan

on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 3 * * *"   # nightly
  workflow_dispatch:

permissions:
  contents: read

jobs:
  chaos-kitten:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      security-events: write   # SARIF upload to code scanning
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false

      - name: Scan the staging API
        id: scan
        uses: Last-Neuron/chaos-kitten@v1
        with:
          target: https://staging.example.com
          spec: openapi.yaml
          token: ${{ secrets.STAGING_API_TOKEN }}
          fail-on: high
```

A complete, commented version is in
[`examples/ci/github-actions.yml`](../../../examples/ci/github-actions.yml).

What you get:

- findings under **Security > Code scanning**, and as annotations on pull
  requests;
- a `chaos-kitten-report` artifact with the HTML, JSON, Markdown, JUnit and
  SARIF reports;
- a summary table on the workflow run page;
- a failed step when a finding is at or above `fail-on` (default `high`).

Text that comes from the target (error messages, finding titles) cannot start
a workflow command. In GitHub Actions the CLI puts an invisible zero-width
space into any output line that would begin with `::` or contain `##[`. The
`--json-output` line keeps the exact text, as JSON escapes.

## Using a config file

The inputs cover the common flags. For identities, login flows, scope rules
or anything else, commit a [config file](../../reference/configuration.md) and
pass it with `config`. Inputs you set override the file.

```yaml
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          config: chaos-kitten.yaml
        env:
          STAGING_USER_A_TOKEN: ${{ secrets.STAGING_USER_A_TOKEN }}
          STAGING_USER_B_TOKEN: ${{ secrets.STAGING_USER_B_TOKEN }}
```

Reference secrets in the config as `${STAGING_USER_A_TOKEN}`; see
[Authentication](../authentication.md). Never commit a token.

## Inputs

<!-- gen_docs:action-inputs:start -->

| Input | Default | Description |
| --- | --- | --- |
| `target` | empty | Base URL of the API under test (in scope). Required unless `config` sets target.base_url. |
| `spec` | empty | OpenAPI 2/3.x, Postman 2.0/2.1 or GraphQL SDL file path or URL. |
| `mcp-endpoints` | empty | MCP servers (Streamable HTTP) to scan, comma- or newline-separated: paths on the target such as /mcp, or in-scope URLs. Each one is passed as `--mcp` and the list replaces `target.mcp_endpoints` of the config. Works without a spec: with no `spec` input and no spec in the config, only the MCP servers are scanned. |
| `config` | empty | Path to a chaos-kitten.yaml config file. The other inputs override it. |
| `profiles` | empty | Attack profiles to run (ids, categories or tags), comma- or newline-separated. Empty = defaults. |
| `exclude-profiles` | empty | Attack profiles to skip, comma- or newline-separated. |
| `intensity` | `medium` | low \| medium \| high |
| `fail-on` | `high` | Fail the step when a finding is at or above this severity (none \| info \| low \| medium \| high \| critical). |
| `min-confidence` | `firm` | Ignore findings below this confidence (tentative \| firm \| certain). |
| `formats` | `sarif,html,json,markdown,junit` | Report formats, comma-separated (sarif, html, json, markdown, junit, pdf). |
| `output-dir` | `chaos-kitten-reports` | Directory for the report files (chaos-kitten-report.<ext>). |
| `token` | empty | Bearer token for the target API (use a secret; it is masked in logs). |
| `headers` | empty | Extra request headers, one 'Name: value' per line. |
| `max-requests` | empty | Hard request budget for the scan. |
| `rate-limit` | empty | Requests per second per host. |
| `allow-destructive` | `false` | Allow DELETE requests and payloads that may modify data. Never on production. |
| `llm-provider` | `none` | none \| auto \| anthropic \| openai \| ollama. Keys come from the environment (ANTHROPIC_API_KEY, OPENAI_API_KEY, OLLAMA_BASE_URL). |
| `upload-sarif` | `true` | Upload the SARIF report to GitHub code scanning (needs `security-events: write`). |
| `sarif-category` | `chaos-kitten` | Code scanning category; set a unique value per scanned API. |
| `upload-artifact` | `true` | Upload the report directory as a workflow artifact. |
| `artifact-name` | `chaos-kitten-report` | Artifact name. Must be unique per job (e.g. include the matrix values). |
| `job-summary` | `true` | Write the Markdown summary to the job summary page. |
| `version` | empty | Chaos Kitten version from PyPI (e.g. 1.0.0). Empty = the version at this action's ref. |
| `python-version` | `3.12` | Python used for the isolated install (the job's own Python is not touched). |
| `args` | empty | Extra command-line arguments for `chaos-kitten scan` (shell-quoted). |

<!-- gen_docs:action-inputs:end -->

`args` is passed to `chaos-kitten scan` after the other inputs, split like a
shell command line but not evaluated. Use it for flags without an input, for
example `args: --concurrency 2 --exclude-profile rate-limit`.

## Outputs

<!-- gen_docs:action-outputs:start -->

| Output | Description |
| --- | --- |
| `status` | Scan status (completed \| incomplete \| failed \| cancelled \| error). |
| `exit-code` | Exit code of the scan (0 ok, 1 fail-on exceeded, 2 usage/config error, 3 incomplete or endpoints not tested for BOLA). |
| `findings` | Number of reported findings. |
| `critical` | Number of critical findings. |
| `high` | Number of high findings. |
| `medium` | Number of medium findings. |
| `low` | Number of low findings. |
| `max-severity` | Highest finding severity, empty when there are no findings. |
| `untested` | Number of endpoints that got no answer from the two-user (BOLA) test. |
| `sarif-file` | Path of the SARIF report (empty if not generated). |
| `html-report` | Path of the HTML report (empty if not generated). |
| `json-report` | Path of the JSON report (empty if not generated). |
| `report-dir` | Directory containing all reports. |

<!-- gen_docs:action-outputs:end -->

Use them in later steps:

```yaml
      - name: Comment on high findings
        if: ${{ always() && steps.scan.outputs.high != '0' }}
        env:
          HIGH: ${{ steps.scan.outputs.high }}
          REPORT: ${{ steps.scan.outputs.html-report }}
        run: echo "$HIGH high findings; see $REPORT in the artifact"
```

## How the step fails

The scan step itself always succeeds so that the SARIF and artifact uploads
run. A final step then exits with the scan's exit code:

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing at or above `fail-on`. |
| 1 | At least one finding at or above `fail-on`. |
| 2 | Usage, config, spec or authentication error. |
| 3 | The scan did not complete (budget, time limit, unreachable target), or an endpoint got [no answer from the two-user test](../authentication.md#endpoints-without-an-answer). |

To report findings without failing the job, set `fail-on: none`. To fail on
anything, set `fail-on: info`. `min-confidence` (default `firm`) drops
`tentative` findings from every report and from the threshold check; see
[Tuning false positives](../tuning-false-positives.md).

## Code scanning notes

- The job needs `security-events: write`.
- Private repositories need GitHub Code Security (formerly Advanced Security)
  for code scanning uploads.
- Pull requests from forks get a read-only token, so the upload is skipped
  there. The upload step uses `continue-on-error`, so this never fails the
  scan; the artifact and job summary still work.
- Set `upload-sarif: false` to keep findings out of code scanning entirely.
- Each SARIF upload replaces the previous results for the same
  `sarif-category`. Use one category per scanned API.

## Scanning several APIs

Use a matrix, and give each entry its own `sarif-category` and
`artifact-name`:

```yaml
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    strategy:
      fail-fast: false
      matrix:
        api:
          - { name: orders, url: "https://orders.staging.example.com", spec: specs/orders.yaml }
          - { name: billing, url: "https://billing.staging.example.com", spec: specs/billing.yaml }
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          target: ${{ matrix.api.url }}
          spec: ${{ matrix.api.spec }}
          token: ${{ secrets.STAGING_API_TOKEN }}
          sarif-category: chaos-kitten-${{ matrix.api.name }}
          artifact-name: chaos-kitten-report-${{ matrix.api.name }}
```

## Scanning a service started in the job

If the API runs inside the job (a container, `docker compose`, or a dev
server), start it before the action, wait until it answers, and scan
`http://localhost:<port>`. The default scope already allows the target host.

```yaml
      - name: Start the API
        run: |
          docker compose up -d api
          for i in $(seq 1 30); do curl -fsS http://localhost:8080/health && break; sleep 2; done
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          target: http://localhost:8080
          spec: openapi.yaml
```

## Scanning MCP servers

If the API also serves [Model Context Protocol](https://modelcontextprotocol.io)
servers for AI agents (Streamable HTTP, such as `/mcp`), list them in
`mcp-endpoints`, one per line or comma-separated. Each entry is a path on the
target or an absolute URL on an allowed domain, and becomes a `--mcp` flag.
The scan lists every server's tools with the default identity (`token`),
reports poisoned tool descriptions, servers that answer without
authentication and dangerous tools, and attacks every tool argument. Tools that
may change state are only called with `allow-destructive: true`.

```yaml
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          target: https://staging.example.com
          spec: openapi.yaml
          mcp-endpoints: |
            /mcp
            /admin/mcp
          token: ${{ secrets.STAGING_API_TOKEN }}
```

Without `spec` (and without a spec in the config), only the MCP servers are
scanned; the action does not look for a spec on the target. The input
replaces `target.mcp_endpoints` from a `config` file. A finding on a tool is
keyed `POST /mcp#tool.<name>` (the SARIF logical location and the reports'
`endpoint`) and reads `POST /mcp · tool <name>` in messages and the job
summary, so each tool gets its own code scanning alerts.

## Gating pull requests from coding agents

Code written by AI coding agents goes through the same review as everyone's,
and a scan of the running change catches what a diff review misses: an
endpoint without an authorization check, a tool that shells out, a tool
description that carries instructions for the model.
[`examples/ci/agent-pr-gate.yml`](../../../examples/ci/agent-pr-gate.yml) runs
on every pull request from a branch in the repository:

1. it waits until the pull request's preview deployment answers;
2. it scans the preview's REST API (with the spec from the pull request, so
   new endpoints are covered) and its MCP servers;
3. it fails the check on a `high` or `critical` finding and uploads SARIF, so
   the findings appear in the pull request.

Make the job a required status check so a pull request with a high finding
cannot be merged. The example passes inputs only, not a `config` file from
the branch under review: a config file there could widen the scan scope and
send the token to another host. Use a token for a test account in the preview
environment, stored as a secret; pull requests from forks get no secrets, so
the example skips them.

## The AI assistant in CI

The assistant is off in CI by default (`llm-provider: none`). To turn it on,
set `llm-provider` and pass the key through `env`. The action then installs
the `ai` extra.

```yaml
      - uses: Last-Neuron/chaos-kitten@v1
        with:
          target: https://staging.example.com
          spec: openapi.yaml
          llm-provider: anthropic
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

For Ollama, set `llm.base_url` in a config file; the server must be reachable
from the runner. See [LLM assistant](../llm-assistant.md) for what is sent.

## Pinning versions

- `uses: Last-Neuron/chaos-kitten@v1` follows the latest 1.x release. Pin a
  release tag such as `@v1.0.0`, or a full commit SHA, for fully reproducible
  runs.
- By default the action installs Chaos Kitten from its own checkout, so the
  action and the scanner always match. Set `version: 1.0.0` to install that
  version from PyPI instead.
- `python-version` (default `3.12`) only affects the isolated install. Your
  job's Python is not touched.
