---
title: Spec diff
description: Compare two versions of an API spec, catch changes that weaken security, and scan only what changed.
order: 3
---

# Spec diff

`chaos-kitten diff` compares two versions of an API specification and lists
what changed, with a severity for every change that can weaken security: an
endpoint that lost its authentication, a new public endpoint, a new
`role` field in a request body. It reads the specs only and sends no requests.

Use it in pull requests to review API changes before they ship, and to limit
a scan to the endpoints that changed.

## Compare two specs

```bash
chaos-kitten diff openapi.old.yaml openapi.yaml
```

Both arguments accept anything a scan accepts: OpenAPI 2.0 and 3.x, Postman
collections and GraphQL SDL, as local files or URLs.

Endpoints are matched by method and path template with parameter names
ignored, so `GET /orders/{orderId}` and `GET /orders/{id}` are the same
endpoint. A renamed path parameter is therefore not reported as a removed and
an added endpoint.

To scan only the new and changed endpoints of the new spec:

```bash
chaos-kitten diff openapi.old.yaml openapi.yaml --scan -c chaos-kitten.yaml
```

## What is flagged

| Change | Severity | Meaning |
| --- | --- | --- |
| `auth_removed` | critical | The endpoint required authentication and no longer does. |
| `auth_made_optional` | critical | An anonymous alternative (`{}`) was added to the endpoint's `security` list. |
| `auth_weakened` | high | A stronger scheme was replaced by a weaker one. |
| `scheme_changed` | high if weaker, else low | A named security scheme changed type or location. |
| `scopes_reduced` | medium | OAuth scopes were dropped from the requirement. |
| `endpoint_added_public` | medium | A new endpoint without authentication in an API that otherwise requires it. |
| `body_field_added` | medium if privilege-like, else low | A new request body field. Names such as `role`, `admin`, `permissions`, `owner`, `tenant` or `balance` are privilege-like. |
| `param_added` | medium if debug- or admin-like, else low | A new parameter. |
| everything else | info | Removed endpoints, type changes, changed responses, deprecations, removed schemes, added auth or scopes. |

A **security regression** is one of the security-relevant changes above with
severity medium or higher. These are the changes worth blocking a merge on.

A removed endpoint is reported as info with a reminder to check that the
route is really gone from the server, not only from the spec.

## Gate a pull request on regressions

The simplest gate is a flag: with `--fail-on-breaking-security`, `diff` exits
`1` when there is at least one security regression. `--json` prints the
change list as one JSON document for scripts.

```bash
chaos-kitten diff openapi.old.yaml openapi.yaml --fail-on-breaking-security
```

With `--scan`, the scan's exit code is combined with the diff's: a scan
problem (`2`, `3`, `130`) wins, otherwise the job fails (`1`) if either the
scan found something at or above `--fail-on` or the diff found a regression.

The diff is also available as a Python API, for a gate with your own rules:

```python
# scripts/api_diff_gate.py
import asyncio
import sys

from chaos_kitten.ingest import diff_surfaces, load_api_surface


async def main(old_spec: str, new_spec: str) -> int:
    old = await load_api_surface(old_spec)
    new = await load_api_surface(new_spec)
    diff = diff_surfaces(old, new)

    for key, change in diff.security_regressions:
        print(f"{change.severity.value:8} {key}  {change.kind.value}: {change.detail}")
    print(diff.summary())
    return 1 if diff.security_regressions else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2])))
```

Example output for a change that drops auth from one endpoint, adds a public
debug route and a `role` field:

```text
medium   GET /internal/debug  endpoint_added_public: new endpoint without authentication
critical GET /orders/{id}  auth_removed: authentication requirement removed
medium   PATCH /users/{id}  body_field_added: new request field 'role'
{'added': 1, 'removed': 0, 'changed': 2, 'unchanged': 0, 'security_regressions': 3, 'max_severity': 'critical'}
```

`SurfaceDiff` also has `added`, `removed`, `changed`, `global_changes`,
`all_changes`, `delta_endpoints` (new and changed endpoints, new version) and
`max_severity`.

## GitHub Actions recipe

Compare the spec in the pull request with the one on the base branch:

```yaml
name: API spec diff

on:
  pull_request:
    paths: ["openapi.yaml"]

permissions:
  contents: read

jobs:
  spec-diff:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install "chaos-kitten==1.*"
      - name: Spec of the base branch
        env:
          BASE_REF: ${{ github.base_ref }}
        run: git show "origin/${BASE_REF}:openapi.yaml" > "${RUNNER_TEMP}/openapi.base.yaml"
      - name: Security changes
        run: |
          chaos-kitten diff "${RUNNER_TEMP}/openapi.base.yaml" openapi.yaml
          python scripts/api_diff_gate.py "${RUNNER_TEMP}/openapi.base.yaml" openapi.yaml
```

The first command prints the full change list for reviewers; the script fails
the job on regressions. If the spec is new on this branch, the `git show`
step fails; guard it or skip the job for that pull request.

In GitLab, the same steps work with `$CI_MERGE_REQUEST_TARGET_BRANCH_NAME`
in place of `github.base_ref`.

## Limits

- The diff only sees what the specs declare. A route that exists on the
  server but not in the spec is invisible to it; a scan of the running API
  covers that case.
- Matching ignores parameter names but not path structure: moving
  `/v1/orders` to `/v2/orders` shows as one removed and one added endpoint.
- Authentication changes are judged from `security` requirements and
  security schemes. Authorization rules inside the application are not in the
  spec, so test them with a scan and two identities (see
  [Authentication](../authentication.md)).
