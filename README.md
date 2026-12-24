<p align="center">
  <a href="https://chaos-kitten.vercel.app/"><img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/brand/banner-light.png" width="860" alt="Chaos Kitten: API security testing that knocks things over before attackers do. An orange kitten pushes a vase off a panel of scan results."></a>
</p>

<h1 align="center">Chaos Kitten</h1>

<p align="center">
  <strong>The free, open-source security scanner for APIs, MCP servers and LLM endpoints.</strong>
</p>

<p align="center">
  <a href="https://github.com/Last-Neuron/chaos-kitten/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Last-Neuron/chaos-kitten/ci.yml?branch=main&style=flat-square&label=tests&labelColor=1c2233" alt="Tests"></a>
  <a href="https://pypi.org/project/chaos-kitten/"><img src="https://img.shields.io/pypi/v/chaos-kitten?label=pypi&style=flat-square&labelColor=1c2233&color=b5d3f5" alt="PyPI version"></a>
  <a href="https://www.npmjs.com/package/chaos-kitten"><img src="https://img.shields.io/npm/v/chaos-kitten?style=flat-square&label=npm&labelColor=1c2233&color=b5d3f5" alt="npm version"></a>
  <a href="https://github.com/Last-Neuron/chaos-kitten/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-b5d3f5?style=flat-square&labelColor=1c2233" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%20to%203.13-f5e198?style=flat-square&labelColor=1c2233" alt="Python 3.10 to 3.13">
  <img src="https://img.shields.io/badge/account-not%20needed-f9c0a4?style=flat-square&labelColor=1c2233" alt="No account needed">
</p>

<p align="center">
  <a href="https://chaos-kitten.vercel.app/"><strong>Website</strong></a> &nbsp;·&nbsp;
  <a href="https://chaos-kitten.vercel.app/demo/"><strong>Live demo</strong></a> &nbsp;·&nbsp;
  <a href="https://chaos-kitten.vercel.app/docs/"><strong>Docs</strong></a> &nbsp;·&nbsp;
  <a href="https://chaos-kitten.vercel.app/learn/"><strong>Security guides</strong></a>
</p>

Chaos Kitten is a command-line scanner that reads your OpenAPI spec and tests the
running API. It checks for broken object level authorization (BOLA) with two user
accounts, and for injection, data leaks and misconfiguration. It also scans MCP
servers for tool poisoning and missing authentication, and chat endpoints for prompt
injection. Run it in CI with SARIF output, or let Claude Code or Cursor run it over
MCP. Every finding comes with the request, the response and a `curl` command that
reproduces it.

<p align="center">
  <a href="#scan-an-api-from-an-openapi-spec"><img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/card-openapi.webp" width="49%" alt="Scan an API from its OpenAPI spec"></a>
  <a href="#test-for-bola-with-two-users-in-ci"><img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/card-bola.webp" width="49%" alt="Test for BOLA with two users, in CI"></a>
  <a href="#scan-an-mcp-server"><img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/card-mcp.webp" width="49%" alt="Scan an MCP server for poisoned and unsafe tools"></a>
  <a href="#run-it-from-claude-code-or-cursor"><img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/card-agent.webp" width="49%" alt="Run it from your agent: Claude Code, Cursor or VS Code"></a>
</p>

## Try it in a minute

Start the bundled lab, an API with holes in it on purpose, and scan it:

```bash
pipx install "chaos-kitten[demo]"
chaos-kitten demo          # terminal 1
chaos-kitten scan --demo   # terminal 2
```

Half a minute later you have a report that opens in any browser, with nothing to
sign up for:

<p align="center">
  <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/report.webp" width="860" alt="The HTML report of a scan of the lab: risk score 100 of 100 and 27 findings (4 critical, 14 high, 5 medium, 2 low, 2 info) on 40 endpoints, from 1,418 requests in 28 seconds.">
</p>

Next: [install options](https://chaos-kitten.vercel.app/docs/getting-started/installation/), with pip, npx and
Docker, and [your first real scan](https://chaos-kitten.vercel.app/docs/getting-started/first-scan/).

## Scan an API from an OpenAPI spec

Point it at the running API and its spec, look at the plan, then scan:

```bash
chaos-kitten init --yes --spec ./openapi.yaml --target https://staging.example.com
chaos-kitten scan --dry-run   # sends no attacks
chaos-kitten scan
```

It reads OpenAPI 2.0 to 3.1, Postman collections and GraphQL. Each attack is compared
with a normal response from the same endpoint, and a status code alone never counts as
proof. The same spec and settings always give the same plan.

**Limit:** it tests what the spec describes. An endpoint missing from the spec is not
scanned.

## Test for BOLA with two users, in CI

Broken object level authorization means that one user can open another user's data by
changing an id. Finding it takes two accounts, so give the scanner two:

```yaml
# chaos-kitten.yaml
version: 1
target:
  base_url: https://staging.example.com
  spec: ./openapi.yaml
auth:
  identities:
    # the user the scan acts as
    default:
      type: bearer
      token: ${API_TOKEN}
    # a second ordinary user
    user_b:
      type: bearer
      token: ${API_TOKEN_USER_B}
```

```bash
chaos-kitten scan --profile bola --fail-on high
```

On the lab, the second user reads the first user's record. The finding says so, and the
command exits with `1`, which fails the build:

<p align="center">
  <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/finding-bola.webp" width="860" alt="A high finding, broken object level authorization, on GET /api/users/user_id: user_b fetched an object that belongs to the default user and got the same response, while an anonymous request was refused.">
</p>

In GitHub Actions, findings show up in code scanning and on the pull request:

```yaml
- uses: Last-Neuron/chaos-kitten@v1
  with:
    config: chaos-kitten.yaml
    fail-on: high
  env:
    API_TOKEN: ${{ secrets.API_TOKEN }}
    API_TOKEN_USER_B: ${{ secrets.API_TOKEN_USER_B }}
```

The whole workflow, permissions included, is in
[GitHub Actions](https://chaos-kitten.vercel.app/docs/guides/ci/github-actions/). There is a page for
[GitLab, Jenkins and Azure](https://chaos-kitten.vercel.app/docs/guides/ci/gitlab-and-others/) too.

It takes the ids from what the API lists to the first user, so your spec needs no real
ones. When it cannot test an endpoint, it says so and the build does not pass.

**Limit:** a scanner cannot know who should own what, so keep your own ownership tests. [How to test for BOLA in CI](https://chaos-kitten.vercel.app/docs/guides/bola-in-ci/)
has both, side by side.

## Scan an MCP server

An MCP server needs no spec. Give the address and the path:

```bash
chaos-kitten scan --target http://127.0.0.1:5000 --mcp /mcp
```

This is what it finds on the lab's server (our run, shortened):

```text
 Severity   Confidence   Rule                       Endpoint
 CRITICAL   certain      command_injection.marker   POST /mcp · tool run_diagnostics [host]
 CRITICAL   firm         sqli.error                 POST /mcp · tool lookup_order [order_id]
 HIGH       certain      path_traversal.file        POST /mcp · tool read_file [path]
 HIGH       firm         mcp.tool-poisoning         POST /mcp · tool add_numbers
 MEDIUM     firm         mcp.auth-missing           POST /mcp
 MEDIUM     firm         mcp.dangerous-capability   POST /mcp · tool run_diagnostics
```

Tool poisoning is text in a tool's description that is meant for the AI model and hidden
from you:

<p align="center">
  <img src="https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/docs/assets/readme/finding-mcp.webp" width="860" alt="A high finding: the MCP tool add_numbers carries hidden instructions for the model. Four signals matched, among them 'Do not tell the user' and 'read the file ~/.ssh'.">
</p>

**Limit:** it scans servers over Streamable HTTP, not local stdio servers. Tools are
called only when they are marked read-only, unless you allow more. Chat endpoints are
tested for prompt injection in the same scan; how well that works against real models
has not been measured. See [MCP servers and LLM endpoints](https://chaos-kitten.vercel.app/docs/guides/mcp-and-llm/).

## Run it from Claude Code or Cursor

`chaos-kitten mcp` lets a coding agent scan the API it is writing, fix what it finds and
scan again before it opens a pull request. For Claude Code:

```bash
pipx install "chaos-kitten[mcp]"
claude mcp add chaos-kitten -- chaos-kitten mcp
```

Then ask: *"Start the API and scan it with chaos-kitten. Fix what it finds and scan
again."* You decide what it may touch:

- An agent can scan only your own machine and private network, unless you add
  `--allow-target` yourself.
- Destructive checks stay off, and every scan has a request budget and a time limit.
- Text from the scanned app is labelled as data, not instructions.

Setup for [Cursor, VS Code and others](https://chaos-kitten.vercel.app/docs/guides/coding-agents/).

`chaos-kitten audit` checks the files that steer an agent, such as `AGENTS.md`, skills,
hooks and MCP configs, for hidden text, look-alike letters, packed code, fake packages,
leaked keys and unsafe commands. It runs nothing and uses no network. To check a skill
before you download it, give its address to `chaos-kitten fetch-audit`. For what no pattern
can see, `chaos-kitten smart-audit` also lets an AI model read them, after showing you what
it would send. See [Agent files](https://chaos-kitten.vercel.app/docs/guides/agent-files/).

## What it checks

| Area | What it looks for |
| --- | --- |
| **Access** | One user reading another's data (BOLA), ordinary users calling admin functions (BFLA), missing login checks, weak JWTs, mass assignment |
| **Injection** | SQL, NoSQL, OS command and template injection, XSS, XXE, path traversal, SSRF |
| **Leaks and setup** | Secrets and personal data in responses, stack traces, CORS, open redirects, cookies, security headers |
| **MCP servers** | Tool poisoning, missing authentication, dangerous tools, and the injection checks through tool arguments |
| **LLM endpoints** | Prompt injection, proven with a token the model has to assemble, and system-prompt leaks |
| **When you ask** | Invalid input (`--fuzz`), multi-step flows (`--stateful`), race conditions (`--race`) |

Findings carry their OWASP API Security, OWASP LLM and CWE ids.
[Every rule, and how it decides](https://chaos-kitten.vercel.app/docs/reference/rules/).

<details>
<summary><strong>How well does it do on its own lab?</strong></summary>

<br>

The repository ships the Vulnerable Kitten Lab, a deliberately insecure API
(REST, an MCP server and a chat assistant) with 27 expected findings and safe
control endpoints and tools that must stay clean. Each run is scored only
against the expectations its modes can reach: 25 need no opt-in mode, 1 more
needs `--stateful`, and 1 needs `--race` with destructive mode. Our runs on
2026-12-22:

| Run | Expected findings found | Findings on safe controls | Total findings | Requests | Time |
| --- | --- | --- | --- | --- | --- |
| `chaos-kitten scan --demo` | 25 of 25 | 0 | 27 | 1,418 | 28 s |
| `--stateful` | 26 of 26 | 0 | 28 | 1,432 | 28 s |
| `--fuzz --fuzz-level 3` | 25 of 25 | 0 | 35 | 1,919 | 38 s |
| `--race --allow-destructive` | 26 of 26 | 0 | 28 | 1,505 | 30 s |

The totals include findings the lab file lists as likely extras, such as
missing security headers and, with `--fuzz`, server errors on invalid input.
A lab built for the scanner is not your API: these numbers show that the
checks work, not how many real bugs a scan will find. The lab's assistant is a
simulated model, so results against real LLMs have not been measured. The
ground truth is in
[`expected_findings.yaml`](https://github.com/Last-Neuron/chaos-kitten/blob/main/examples/demo_api/expected_findings.yaml),
and CI scores a scan of the lab against it on every pull request.

</details>

## Safe by default

Use it only on systems you own or have permission to test, and prefer a staging
environment: a scan sends real attack traffic, and `POST`, `PUT` and `PATCH` requests can
leave odd values behind.

- **Stays on target.** Only the host you name. Cloud metadata addresses are always blocked.
- **Avoids damage.** No `DELETE`, and nothing whose name says delete, cancel or reset, unless you allow it.
- **Goes easy.** 10 requests a second and 10,000 a scan, unless you change it.
- **Keeps a record.** Every request is logged, and credentials are redacted.
- **Needs no AI.** An [optional assistant](https://chaos-kitten.vercel.app/docs/guides/llm-assistant/) can suggest payloads and lower a finding's confidence, never raise it.

The details are in [Scope and safety](https://chaos-kitten.vercel.app/docs/guides/scope-and-safety/).

## Is it the right tool?

- **Yes** for security checks of your own APIs, MCP servers and LLM endpoints, with evidence, in CI or from a coding agent.
- **ZAP or Burp Suite** suit crawling a whole web app or testing by hand. **Nuclei** suits known CVEs across many hosts.
- **Schemathesis** suits crashes and spec violations, and works well next to this. **garak** and **promptfoo** red-team the model itself.

The longer version: [Comparison](https://chaos-kitten.vercel.app/docs/project/comparison/).

## Contributing

Contributions are welcome, from a typo fix to a new check. A good first step is an attack
profile: a YAML file with payloads, which you can test against the lab. Start with
[CONTRIBUTING.md](https://github.com/Last-Neuron/chaos-kitten?tab=contributing-ov-file) and the
[code of conduct](https://github.com/Last-Neuron/chaos-kitten?tab=coc-ov-file).

Found a hole in Chaos Kitten itself? Please report it privately, as the
[security policy](https://github.com/Last-Neuron/chaos-kitten/security/policy) describes.

<p align="center">
  <a href="https://github.com/Last-Neuron/chaos-kitten/graphs/contributors">
    <img src="https://contrib.rocks/image?repo=Last-Neuron/chaos-kitten" alt="Contributors to Chaos Kitten">
  </a>
</p>

<p align="center">
  A <a href="https://github.com/Last-Neuron">Last Neuron</a> project, under the <a href="https://github.com/Last-Neuron/chaos-kitten/blob/main/LICENSE">MIT license</a>.
</p>
