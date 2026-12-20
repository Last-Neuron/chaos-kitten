---
title: Development
description: Set up a development environment, run the checks and tests, use the lab benchmark, and build the dashboard, docs and website.
order: 1
---

# Development

This page is for people changing Chaos Kitten itself. To contribute, also
read [CONTRIBUTING.md](../CONTRIBUTING.md).

## Setup

You need Python 3.10 or newer, [uv](https://docs.astral.sh/uv/), and git.
Node.js 20 or newer is only needed for the dashboard and the website.

```bash
git clone https://github.com/Last-Neuron/chaos-kitten.git
cd chaos-kitten
make dev            # .venv with the dev, ai and mfa extras, plus pre-commit hooks
source .venv/bin/activate
chaos-kitten --version
```

`make dev` installs the package in editable mode, so code changes take effect
immediately. `EXTRAS=dev make dev` skips the optional extras; the test suite
skips tests whose extras are missing.

## Everyday commands

`make help` lists every target. The ones you will use most:

| Command | What it does |
| --- | --- |
| `make check` | Lint, type-check, test, and verify generated files. Run it before opening a pull request. |
| `make lint` | `ruff check .` |
| `make fmt` | `ruff format .` and `ruff check --fix .` |
| `make typecheck` | `mypy` in strict mode over `chaos_kitten/`. |
| `make test` | `pytest -q` |
| `make test-e2e` | Scan the demo lab and score the result (see below). |
| `make schema` | Regenerate `schemas/chaos-kitten.schema.json` from the config models. |
| `make lab` | Run the vulnerable lab on `127.0.0.1:5000`. |
| `make demo` | Scan the running lab with `chaos-kitten scan --demo`. |
| `make dashboard` | Build the React dashboard into `chaos_kitten/server/static`. |
| `make build` | Build the dashboard, then the sdist and wheel into `dist/`. |
| `make docker` / `make smoke-docker` | Build the container image and smoke-test it. |
| `make website` | Build the website. |

## Tests

Tests live in `tests/<area>/`, mirroring the packages:

| Area | Covers |
| --- | --- |
| `tests/ingest` | OpenAPI, Postman and GraphQL parsing, `$ref` resolution, example values, spec diff. |
| `tests/planning` | Baseline requests, injection points, payload placement, the planner. |
| `tests/http` | The executor: scope, safety, rate limits, retries, auth, redaction, audit. |
| `tests/profiles` | Profile loading and validation, and safety rules for every built-in payload. |
| `tests/detection` | Every active and passive check, against vulnerable and safe responses. |
| `tests/reporting` | Every report format, including SARIF schema validation and escaping. |
| `tests/llm` | The optional assistant, with fake providers. |
| `tests/engine`, `tests/cli`, `tests/server` | The scan engine, the command line and the dashboard API. |
| `tests/e2e` | Full scans of the demo lab (marked `e2e`). |

Run one area, or skip the slow tests:

```bash
pytest tests/detection -q
pytest -m "not e2e and not slow"
```

Rules for tests:

- **No real network.** Use `httpx.MockTransport` or `httpx.ASGITransport` for HTTP,
  and the lab on `127.0.0.1` for end-to-end tests. `tests/conftest.py` blocks
  connections to non-loopback addresses (opt out with `@pytest.mark.network`).
- Every test gets its own `CHAOS_KITTEN_HOME`; LLM keys, `CHAOS_KITTEN_*` and
  `GITHUB_*` variables are removed from the environment.
- Bound the time of hostile-input tests with the `assert_fast` fixture, not
  your own `time.perf_counter()` arithmetic.
- Use `tmp_path`; never write into the repository.
- Every test file must pass on its own and in any order.
- **No real targets or secrets.** Use `example.com` hosts and obviously fake
  values such as `AKIAIOSFODNN7EXAMPLE`. Never commit a real token, even an
  expired one.

## The lab and the benchmark

The Vulnerable Kitten Lab is the reference target. Its code is in
`chaos_kitten/demo/lab.py` (so `chaos-kitten demo` can run it from an
installed package), with the documentation, Dockerfile and expected results in
[`examples/demo_api/`](../examples/demo_api/).

- Every intentional vulnerability is tagged `VULN-NN` in the code and listed in
  `expected_findings.yaml`, with the rule id that must find it.
- Safe control endpoints are tagged `SAFE`. A finding on one of them is a
  false positive.

`make test-e2e` runs `scripts/e2e_benchmark.sh`: it starts the lab if nothing
answers on port 5000, scans it with the lab's config, scores the findings
with `scripts/check_benchmark.py` against `expected_findings.yaml`, and
validates the SARIF report with `scripts/check_sarif.py`. Any change to
detection must keep the benchmark passing, with no findings on safe
endpoints. If you add a vulnerability to the lab, add it to
`expected_findings.yaml` and to the lab README in the same pull request.

## Generated files

Some files are generated from the code and must not be edited by hand:

| File | Generator | Check |
| --- | --- | --- |
| `schemas/chaos-kitten.schema.json` | `python scripts/gen_schema.py` | `python scripts/gen_schema.py --check` (part of `make check`) |
| `docs/reference/*.md` | `python scripts/gen_docs.py` | `python scripts/gen_docs.py --check` |
| The inputs and outputs tables in `docs/guides/ci/github-actions.md` | `python scripts/gen_docs.py` (from `action.yml`) | `python scripts/gen_docs.py --check` |

`gen_docs.py` reads the config models, the check registry, the built-in
profiles, the report models and `action.yml`. It fails if a config key, report
field or rule has no description, so documenting a new setting is part of
adding it: add the text to the tables at the top of the script. `--check`
exits with code 1 when a page is stale.

## Documentation

The docs are Markdown in `docs/` and render both on GitHub and on the website
at `/docs`. Each page starts with front matter:

```markdown
---
title: Writing profiles
description: One sentence for search results and link previews.
order: 9
---
```

`order` sorts pages within a folder. Use relative links to other `.md` files
so they work in both places. GitHub alert blocks (`> [!NOTE]`,
`> [!WARNING]`) render as callouts on the site. Folders named `internal` or
`reviews` are not published.

To preview the site locally:

```bash
cd website
npm ci
npm run dev        # http://localhost:3000/docs
```

## Dashboard

The dashboard is a React and TypeScript app in `dashboard/`, built with Vite.

```bash
cd dashboard
npm ci
npm run dev:mock    # runs against a mock API, no backend needed
npm run dev         # proxies to a running `chaos-kitten serve`
npm test && npm run lint && npm run typecheck
```

`make dashboard` builds it into `chaos_kitten/server/static/`, which the
Python package serves and ships in the wheel. The built files are not
committed.

## Architecture

[Architecture](concepts/architecture.md) explains the scan pipeline and the
package layout, and [Detection model](concepts/detection-model.md) explains
how checks decide what is a finding. New checks go in
`chaos_kitten/detection/`, are registered in `detection/registry.py`, and
need a built-in profile and tests against both vulnerable and safe responses.

## Releases

Releases are tag-driven and published from CI to PyPI, GHCR and the GitHub
Action's `v1` tag. Maintainers follow
[.github/RELEASING.md](../.github/RELEASING.md).
