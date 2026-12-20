<!-- Thanks for contributing to Chaos Kitten! Keep PRs focused; one change per PR. -->

## What and why

<!-- What does this change and why? Link the issue: "Fixes #123". -->

## Type of change

- [ ] Bug fix
- [ ] False-positive / false-negative fix in a check
- [ ] New attack profile or check
- [ ] New feature
- [ ] Breaking change (config keys, CLI flags, report formats, exit codes, Python API)
- [ ] Documentation / CI / chore

## Checklist

- [ ] `make check` passes (ruff, mypy, pytest)
- [ ] Tests added or updated for the change (no real network: use `httpx.MockTransport` or a server on 127.0.0.1)
- [ ] Detection changes: `make test-e2e` still passes the demo-lab benchmark, and no new findings on the lab's safe endpoints
- [ ] New or changed profiles: `chaos-kitten profiles validate <dir>` passes; payloads are non-destructive or marked `destructive: true`
- [ ] Docs updated (`docs/`, README, `examples/`) and a `CHANGELOG.md` entry under the pending release
- [ ] Config schema changed? Ran `python scripts/gen_schema.py`
- [ ] No real third-party targets, credentials, tokens or personal data in code, tests, fixtures or screenshots
