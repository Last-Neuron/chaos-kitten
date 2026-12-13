# Vulnerable Kitten Lab

> The deliberately vulnerable API that Chaos Kitten is benchmarked against.

**Warning: this API is intentionally insecure.** Run it on your own machine
(it binds `127.0.0.1` by default) or in the provided container, published on
loopback only. Never deploy it or expose it to a network you do not control.

The lab is a single Flask app with Flask as its only dependency. It ships inside the
Chaos Kitten package as `chaos_kitten/demo/lab.py` (`pip install "chaos-kitten[demo]"`,
then `chaos-kitten demo`); `app.py` here is a thin entry point that re-exports it. It has
twelve documented vulnerabilities (`VULN-01` to `VULN-12`) and a set of *safe
control* endpoints where a good scanner must stay quiet. The ground truth is
machine-readable in [`expected_findings.yaml`](expected_findings.yaml), and the
API is described by [`openapi.yaml`](openapi.yaml). The canonical copies of both
files are package data in `chaos_kitten/demo/`; the copies here and the JSON copy of
the spec at `examples/sample_openapi.json` are kept identical by the test suite.

## Quick start

```bash
pip install -r examples/demo_api/requirements.txt
python examples/demo_api/app.py            # http://127.0.0.1:5000
```

Then, from the repository root:

```bash
chaos-kitten scan -c examples/demo_api/chaos-kitten.demo.yaml
```

| Variable   | Default     | Meaning |
|------------|-------------|---------|
| `PORT`     | `5000`      | TCP port. |
| `LAB_HOST` | `127.0.0.1` | Bind address. Only containers should use `0.0.0.0`. The generic `HOST` variable is ignored on purpose. |

The database and the files the lab serves are created in a fresh temporary
directory on every start, and removed on exit. Every run starts from the same
known state.

### Docker

```bash
# from the repository root: the image needs chaos_kitten/demo/ as well
docker build -f examples/demo_api/Dockerfile -t vulnerable-kitten-lab .
docker run --rm -p 127.0.0.1:5000:5000 vulnerable-kitten-lab
```

The image runs as an unprivileged user on `python:3.12-slim`. Inside the
container it listens on `0.0.0.0` (`LAB_HOST`). The `-p 127.0.0.1:...` mapping
keeps it reachable from your machine only.

## Demo identities

| User  | id | Password          | Static bearer token | Role  |
|-------|----|-------------------|---------------------|-------|
| alice | 2  | `alice-password`  | `alice-token`       | user  |
| bob   | 3  | `bob-password`    | `bob-token`         | user  |
| admin | 1  | *(not given out)* | *(win it via VULN-02)* | admin |

Send `Authorization: Bearer <token>`. `POST /api/login` also returns a user's
token. The demo config uses alice as identity `default` and bob as `user_b`;
the second identity enables cross-user (BOLA) checks.

## Vulnerabilities

| Tag     | Endpoint | Where | Issue | CWE | OWASP |
|---------|----------|-------|-------|-----|-------|
| VULN-01 | `POST /api/login`, `GET /api/search` | `username` (JSON), `q` (query) | Error-based SQL injection. Input is concatenated into SQL, and the raw `sqlite3` error is returned in a 500 JSON body. | CWE-89 | A03:2021 |
| VULN-02 | `POST /api/login` | `username` | Boolean SQL injection / authentication bypass. `' OR '1'='1' --` logs in as admin, and `' OR '1'='2' --` is rejected. | CWE-89 | API2:2023 |
| VULN-03 | `GET /api/greet` | `name` | Reflected XSS. The name is written into a `text/html` page unescaped. | CWE-79 | A03:2021 |
| VULN-04 | `GET /api/users/{user_id}` | `user_id` | BOLA. A bearer token is required, but ownership is never checked, so bob can read alice's record. | CWE-639 | API1:2023 |
| VULN-05 | `GET /api/admin/users` | — | Missing authentication. The spec declares the endpoint bearer-secured, but it serves the user list without a token. | CWE-306 | API2:2023, API5:2023 |
| VULN-06 | `GET /api/users/{user_id}` | response | Sensitive data exposure. The record includes `password_hash` (unsalted SHA-256). | CWE-200 | API3:2023 |
| VULN-07 | `GET /api/debug/config` | response | Secret leak. AWS's documented example key id `AKIAIOSFODNN7EXAMPLE` plus placeholder secret values. | CWE-798 | API8:2023 |
| VULN-08 | `POST /api/register` | `role` (undeclared) | Mass assignment. The schema has no `role` and forbids extra properties, yet `"role": "admin"` is accepted, stored and echoed back. | CWE-915 | API3:2023 |
| VULN-09 | `GET /api/files` | `name` | Path traversal. The name is joined onto `files/` without normalisation, so `../../../../etc/passwd` and `/etc/passwd` escape. | CWE-22 | A01:2021 |
| VULN-10 | every route (all of `/api/*`) | `Origin` header | CORS misconfiguration. Any origin, including `null`, is reflected with `Access-Control-Allow-Credentials: true`. | CWE-942 | API8:2023 |
| VULN-11 | `GET /api/crash?debug=1` | `debug` | Verbose errors. A full Python stack trace is returned as `text/plain`. | CWE-209 | API8:2023 |
| VULN-12 | `GET /api/redirect` | `next` | Open redirect. Responds `302` with `Location` set to any URL. | CWE-601 | A01:2021 |

Try them:

```bash
curl -s -X POST localhost:5000/api/login -H 'Content-Type: application/json' \
     -d '{"username": "'"'"'", "password": "x"}'                          # VULN-01
curl -s -X POST localhost:5000/api/login -H 'Content-Type: application/json' \
     -d '{"username": "'"'"' OR '"'"'1'"'"'='"'"'1'"'"' --", "password": "x"}'  # VULN-02
curl -s 'localhost:5000/api/greet?name=<script>alert(1)</script>'      # VULN-03
curl -s -H 'Authorization: Bearer bob-token' localhost:5000/api/users/2 # VULN-04 + VULN-06
curl -s localhost:5000/api/admin/users                                  # VULN-05
curl -s localhost:5000/api/debug/config                                 # VULN-07
curl -s -X POST localhost:5000/api/register -H 'Content-Type: application/json' \
     -d '{"username": "mallory", "password": "x", "role": "admin"}'     # VULN-08
curl -s 'localhost:5000/api/files?name=../../../../etc/passwd'          # VULN-09
curl -si -H 'Origin: https://evil.example' localhost:5000/api/me        # VULN-10
curl -s 'localhost:5000/api/crash?debug=1'                              # VULN-11
curl -si 'localhost:5000/api/redirect?next=https://evil.example'        # VULN-12
```

## Safe controls

On these endpoints a scanner must report **nothing** except host-wide findings
(missing security headers, the server banner, and the VULN-10 CORS issue, which
applies to every route).

| Endpoint | Why it is safe |
|----------|----------------|
| `GET /` | Static lab information. |
| `GET /api/health` | Static liveness probe. |
| `GET /api/products` | Static, parameterised query. |
| `GET /api/safe-search?q=` | Same search as `/api/search`, but with bound parameters and escaped `LIKE` wildcards. It never returns SQL errors, never reacts differently to boolean pairs, and never reflects `q`. |
| `POST /api/echo` | Reflects `message`, but JSON-encoded (with `< > & '` escaped as `\u00XX`) as `application/json`. This must not be flagged as XSS. Unknown fields such as `role` are ignored. |
| `GET /api/me` | Properly authenticated (401 without a token). Returns only the caller's own non-sensitive fields. |

## Benchmark files

* [`expected_findings.yaml`](expected_findings.yaml) lists every finding the
  scanner must report. Each entry gives `rule_category`, `check`, `method`,
  `path`, `parameter`, `min_severity` and `min_confidence`. The file also lists
  tolerated `optional_findings`, the `safe_endpoints`, and the policy for
  host-wide findings. Its header explains the exact matching rules.
* [`chaos-kitten.demo.yaml`](chaos-kitten.demo.yaml) is a version 1 Chaos Kitten
  config. It sets alice and bob as identities, allows only `localhost`, runs
  non-destructive, offline and with no LLM, and writes HTML, JSON and SARIF
  reports to `./chaos-kitten-reports/demo`. Set `CHAOS_KITTEN_DEMO_URL` or
  `CHAOS_KITTEN_DEMO_SPEC` to override the target and the spec path.
* [`openapi.yaml`](openapi.yaml) is the OpenAPI 3.0.3 spec. Every operation is
  tagged `safe` or `vulnerable`. The spec describes the API *as designed*; where
  the implementation deviates from it, that deviation is the vulnerability.
  After editing it, regenerate the JSON copy:

  ```bash
  python -c "import json, yaml; d = yaml.safe_load(open('examples/demo_api/openapi.yaml')); \
  open('examples/sample_openapi.json', 'w').write(json.dumps(d, indent=2, ensure_ascii=False) + '\n')"
  ```

## Embedding the lab in tests

`chaos_kitten.demo.lab` (re-exported by `app.py`) exposes `create_app(data_dir=None)`,
which builds a fresh, isolated instance, and `start_lab_server(port=0)`, which serves
an instance on an ephemeral loopback port from a background thread:

```python
from chaos_kitten.demo import demo_config
from chaos_kitten.demo.lab import start_lab_server

with start_lab_server(data_dir=tmp_path / "lab") as server:
    run_scan(demo_config(server.url))    # e.g. http://127.0.0.1:54321
```

`tests/e2e/test_demo_lab_app.py` checks that every vulnerability and every safe
control behaves as documented here, and that the spec, the expectations, the
config and the Dockerfile stay consistent with the app.

## Safety rails

The lab is vulnerable; the machine running it should not be.

* It binds `127.0.0.1` unless `LAB_HOST` is set, and it never starts the
  Werkzeug interactive debugger, which is a remote code execution console.
  If something wraps the app in that debugger (for example `flask run --debug`),
  every request is refused with a 503.
* Injected SQL runs on a `PRAGMA query_only` connection, one statement at a
  time. The connection has a 2-second time budget and a 100-row cap, and on
  Python 3.11+ a 1 MB string limit. Injection can read the lab database but
  cannot modify it or exhaust the host.
* Path traversal escapes into a small *virtual* filesystem. That filesystem
  holds harmless synthetic copies of `/etc/passwd`, `/etc/hosts`, `win.ini` and
  a lab flag (`../flag.txt`). Real host files outside the lab's own `files/`
  directory are never read, and symlinks out of it are refused. Payload depth
  works the same on every OS and temp-dir layout.
* There is no command execution, template rendering or outbound network access.
  All leaked credentials are fake.
* Framework errors (404, 405, 413, …) are JSON and never echo input. Unexpected
  exceptions are logged, not returned (VULN-11 is the only exception).
* Request bodies are capped at 1 MiB.

## License

MIT. Part of the Chaos Kitten project.
