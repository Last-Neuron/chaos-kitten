---
title: How to test an API for BOLA in CI
description: "Test an API for broken object level authorization (BOLA) in CI with two users: a pytest example, the same check as a scan, and a full GitHub Actions workflow."
order: 13
---

# How to test an API for BOLA in CI

To test for broken object level authorization (BOLA), sign in as two ordinary
users, ask for the first user's object as the second user, and fail the build
unless the API refuses. Do it in your own tests for the rules you know, and with
a scan for the endpoints you forgot.

| Request | Expected answer |
| --- | --- |
| Asha opens her own order | `200` |
| Ben opens Asha's order | `403` or `404` |
| Nobody is signed in | `401` or `403` |

The example is a small orders API. Everything on this page is in
[`examples/bola_ci/`](../../examples/bola_ci/) and was run as shown.

## The bug

```python
@app.get("/orders/{order_id}")
def get_order(order_id: int, user: User) -> dict:
    order = ORDERS.get(order_id)
    if order is None:
        raise HTTPException(404, "No such order")
    return order          # nobody checked whose order it is
```

The fix is one condition: `if order is None or order["owner"] != user`.

## The test, in pytest

```python
@pytest.mark.parametrize(
    ("order_id", "user", "expected"),
    [
        (1041, ASHA, 200),  # your own order
        (1041, BEN, 404),  # someone else's
        (1042, BEN, 200),
        (1042, ASHA, 404),
    ],
)
def test_only_the_owner_can_read_an_order(order_id, user, expected):
    assert client.get(f"/orders/{order_id}", headers=user).status_code == expected
```

With the bug, two of the five tests in the file fail. With the fix, all pass.
Write one table like this for every kind of object. It is the only place that
can hold rules such as "a manager may see the team's orders".

## The same check, as a scan

Give Chaos Kitten both users:

```yaml
# chaos-kitten.yaml
version: 1
target:
  base_url: http://127.0.0.1:8000
  spec: http://127.0.0.1:8000/openapi.json
auth:
  identities:
    default: { type: bearer, token: "${API_TOKEN}" }
    user_b: { type: bearer, token: "${API_TOKEN_USER_B}" }
```

```bash
chaos-kitten scan --profile bola --fail-on high
```

With the bug, the scan finds it and exits with `1`:

```text
 Severity   Confidence   Rule              Endpoint
 HIGH       firm         bola.cross_user   GET /orders/{order_id} [order_id]
 LOW        firm         headers.missing   (host-wide)
```

With the fix, the first line is gone and the exit code is `0`.

### What the scan needs from your spec

Two things decide whether an endpoint is really tested. Check both, because a
scan that could not test an endpoint also exits with `0`.

1. **An example id that belongs to the first user.** The scanner asks for the id
   in the spec's `example` or `examples`. Without one it tries `1`, and when that
   answers `404` there is nothing to compare. In FastAPI:

   ```python
   order_id: Annotated[int, Path(examples=[1041])]
   ```

2. **A way to tell the users apart.** The finding is `high` and `firm` when the
   object names the first user. The scanner learns who that is from a
   `GET /me` or `/userinfo` endpoint, or from a JWT's claims. Without either, the
   same leak is reported as `medium` and `tentative`, so use `--fail-on medium`,
   and in the GitHub Action also `min-confidence: tentative`.

## In GitHub Actions

```yaml
name: Authorization tests
on: [pull_request]
permissions:
  contents: read
jobs:
  bola:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # findings in code scanning
    steps:
      - uses: actions/checkout@v5
        with:
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt pytest httpx
      - run: pytest                       # the rules you know
      - run: |
          uvicorn app:app --port 8000 &
          curl --retry 10 --retry-connrefused --silent http://127.0.0.1:8000/openapi.json > /dev/null
      - uses: Last-Neuron/chaos-kitten@v1  # the endpoints you forgot
        with:
          config: chaos-kitten.yaml
          profiles: bola
          fail-on: high
        env:
          API_TOKEN: asha-token
          API_TOKEN_USER_B: ben-token
```

Use test accounts made for CI. If they are real accounts on a staging system,
keep their tokens in repository secrets. All the action's options are in
[GitHub Actions](ci/github-actions.md).

## What a scanner cannot know

A scan sees that Ben could read Asha's order. It cannot know whether they share a
household account, or that a manager may see a team's orders but not another
team's. It reads objects; it does not try every way to change them. So let the
scan look wide, and let your own tests hold the rules.

## See also

- [Authentication](authentication.md): log in as each user, with JWTs, cookies
  or OAuth
- [Rules reference](../reference/rules.md): `bola.cross_user` and
  `bola.enumeration`
- OWASP: [API1:2023 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)
