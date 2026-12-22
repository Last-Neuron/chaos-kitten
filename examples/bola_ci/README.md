# BOLA in CI: a worked example

The code behind
[How to test an API for BOLA in CI](../../docs/guides/bola-in-ci.md): a small
orders API, its ownership tests, and the scan of the same rule.

```bash
pip install fastapi uvicorn pytest httpx chaos-kitten
pytest                                         # 5 passed
BROKEN=1 uvicorn app:app --port 8000 &         # the version with the bug
API_TOKEN=asha-token API_TOKEN_USER_B=ben-token \
  chaos-kitten scan --profile bola --fail-on high   # finds it, exits 1
```
