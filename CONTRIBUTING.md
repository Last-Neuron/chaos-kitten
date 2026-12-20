# Contributing to Chaos Kitten

Thanks for helping. Chaos Kitten welcomes contributions of every size: a typo
fix, a false-positive report, a new attack profile, or a new check. This page
explains how to get set up and what a good pull request looks like.

Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

> [!IMPORTANT]
> **Security problems in Chaos Kitten itself** (the scanner, the dashboard,
> the MCP server, the reports, the GitHub Action or the container image) must be reported
> privately, as described in [SECURITY.md](SECURITY.md). Never open a public
> issue or pull request for them.

## Ways to contribute

- **Report a bug** or a **false positive** with the
  [issue forms](https://github.com/Last-Neuron/chaos-kitten/issues/new/choose).
  False-positive reports with a minimal response that triggers the finding
  are some of the most valuable contributions there are.
- **Propose or write an attack profile**: see
  [Writing profiles](docs/guides/writing-profiles.md) and the
  "New attack profile" issue form.
- **Improve the docs** in [`docs/`](docs/). Every page has front matter and
  renders on GitHub and on the website.
- **Pick up an issue** labelled `good first issue` or `help wanted`. Comment
  on it first so two people do not do the same work.
- **Ask and answer questions** in
  [Discussions](https://github.com/Last-Neuron/chaos-kitten/discussions).

For anything bigger than a bug fix (a new check, a new config key, a new CLI
flag, a change to a report format), open an issue first and agree on the
approach. It saves everyone a rewrite.

## Development setup

You need Python 3.10 or newer, [uv](https://docs.astral.sh/uv/) and git.

```bash
git clone https://github.com/Last-Neuron/chaos-kitten.git
cd chaos-kitten
make dev                  # .venv with dev extras and the pre-commit hooks
source .venv/bin/activate
make check                # lint + type-check + tests + generated-file checks
```

`make help` lists all targets. [docs/development.md](docs/development.md)
covers the test layout, the lab benchmark, generated files, the dashboard and
the website in more detail.

## Checks

Before you open a pull request, run:

```bash
make check
```

It runs `ruff check`, `mypy` in strict mode, the test suite, and verifies that
`schemas/chaos-kitten.schema.json` is up to date. If you changed the config
schema, the report models, the rules or `action.yml`, also run:

```bash
python scripts/gen_schema.py
python scripts/gen_docs.py
```

and commit the regenerated files. `python scripts/gen_docs.py --check` must
pass.

## Tests

Tests live in `tests/<area>/`, next to the code they cover:
`tests/ingest`, `tests/planning`, `tests/http`, `tests/profiles`,
`tests/detection`, `tests/reporting`, `tests/llm`, `tests/engine`,
`tests/cli`, `tests/server` and `tests/e2e`.

```bash
pytest tests/detection -q               # one area
pytest -m "not e2e and not slow"        # the fast set
```

Every change needs tests. For detection changes, add at least one test where
the check must fire and one where it must not (the safe case is usually the
more important one).

Tests must not use the network: use `httpx.MockTransport` (or `httpx.ASGITransport`),
and the demo lab on `127.0.0.1` for end-to-end tests. `tests/conftest.py` fails any
test that connects to a non-loopback address; mark a test `@pytest.mark.network`
only if it truly needs the network. Use `tmp_path` and never write
into the repository.

## The lab

The Vulnerable Kitten Lab is the reference target for detection work:

```bash
make lab          # http://127.0.0.1:5000, intentionally vulnerable
make demo         # scan it
make test-e2e     # scan it and score the result against expected_findings.yaml
```

Any change to detection must keep `make test-e2e` passing and must not
produce findings on the lab's `SAFE` endpoints. If you add a vulnerability to
the lab, document it in `examples/demo_api/README.md` and
`expected_findings.yaml` in the same pull request. Never expose the lab to a
network.

## Writing a profile

Attack profiles are YAML files in `chaos_kitten/profiles/builtin/`. The
schema, the matchers and the options of each built-in check are described in
[Writing profiles](docs/guides/writing-profiles.md). Validate with:

```bash
chaos-kitten profiles validate chaos_kitten/profiles/builtin
```

Payloads must be safe to send to a staging system. Mark anything that writes,
deletes or could exhaust a server with `destructive: true`, and only reference
reserved hosts such as `example.com`. The tests in `tests/profiles/` enforce
this for every built-in profile.

## No real targets, no real secrets

- Never use a real third-party API, website or host in code, tests, fixtures,
  examples, docs or screenshots. Use `example.com`, `example.org`,
  `*.invalid`, `localhost` or the demo lab.
- Never commit real credentials, tokens, keys or personal data, not even
  expired or revoked ones. Use obvious fakes such as `AKIAIOSFODNN7EXAMPLE`
  or `test-token`.
- Never scan a system you are not allowed to test while working on Chaos
  Kitten. See [Safety and legal](docs/project/safety-and-legal.md).

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit
messages and pull request titles:

```text
feat(detection): add an LDAP injection profile
fix(http): keep the request budget when a retry is refused
docs: explain BOLA with two identities
test(ingest): cover Postman environments with nested variables
```

Common types: `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`,
`ci`, `chore`. Mark breaking changes with `!` (`feat(config)!: ...`) and
explain the migration in the body.

## Pull requests

Keep each pull request focused on one change. The template asks you to
confirm:

- [ ] `make check` passes (ruff, mypy, pytest, generated files).
- [ ] Tests were added or updated, without real network access.
- [ ] Detection changes: `make test-e2e` passes and there are no new findings
      on the lab's safe endpoints.
- [ ] New or changed profiles: `chaos-kitten profiles validate <dir>` passes
      and payloads are non-destructive or marked `destructive: true`.
- [ ] Docs updated (`docs/`, README, `examples/`) and a `CHANGELOG.md` entry
      added under the pending release.
- [ ] Config schema changed: `python scripts/gen_schema.py` was run.
- [ ] No real third-party targets, credentials, tokens or personal data
      anywhere in the change.

A maintainer will review your pull request. Small follow-up requests are
normal; they are about keeping the scanner safe and its findings trustworthy,
not about you.

## Licensing

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE) that covers the project.
