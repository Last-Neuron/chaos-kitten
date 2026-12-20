"""Builders for realistic (and hostile) ScanResults used by the reporting tests.

``sample_result()`` models a nightly scan of a vulnerable e-commerce API with
findings of every severity and confidence, recorded exchanges, a baseline,
coverage with a skipped endpoint, warnings and credentials that must never
reach a report. ``hostile_result()`` stuffs every displayed field with
markup, template syntax and control characters.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from chaos_kitten.models import (
    Confidence,
    EndpointCoverage,
    Evidence,
    Exchange,
    Finding,
    JsonBody,
    ParamLocation,
    RequestRecord,
    RequestSpec,
    ResponseRecord,
    ScanResult,
    ScanStats,
    ScanStatus,
    Severity,
)

BASE = "https://api.petshop.example"
T0 = datetime(2026, 12, 8, 6, 53, 0, tzinfo=timezone.utc)
REAL_TOKEN = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJyZWFsLXVzZXIifQ.c2VjcmV0LXNpZ25hdHVyZS12YWx1ZQ"
)
REAL_PASSWORD = "S3cr3t-Passw0rd!"
REAL_SESSION = "s%3AqP9Lx2Vb7Rk4Tn8Wm1Zc5Hd3Fg6Js0Ay.Kk2pL9"
FORGED_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIn0."

_COMMON_RESP = [
    ("Server", "nginx/1.18.0 (Ubuntu)"),
    ("Date", "Tue, 08 Dec 2026 06:53:12 GMT"),
]


def make_exchange(
    method: str,
    path: str,
    *,
    query: str = "",
    req_headers: list[tuple[str, str]] | None = None,
    req_body: str = "",
    status: int = 200,
    reason: str = "OK",
    resp_headers: list[tuple[str, str]] | None = None,
    resp_body: str | dict[str, Any] | list[Any] = "",
    content_type: str = "application/json",
    identity: str | None = "default",
    spec: RequestSpec | None = None,
    elapsed_ms: float = 38.0,
    ex_id: str = "ex",
    base: str = BASE,
) -> Exchange:
    """A recorded request/response pair as the executor would store it."""
    body = resp_body if isinstance(resp_body, str) else json.dumps(resp_body)
    url = f"{base}{path}" + (f"?{query}" if query else "")
    headers = [("User-Agent", "chaos-kitten/1.0.0"), ("Accept", "*/*")]
    if identity is not None:
        headers.append(("Authorization", "Bearer [REDACTED]"))
    headers += req_headers or []
    if req_body and not any(k.lower() == "content-type" for k, _ in headers):
        headers.append(("Content-Type", "application/json"))
    return Exchange(
        id=ex_id,
        spec=spec or RequestSpec(method=method, path=path, identity=identity),
        request=RequestRecord(method=method, url=url, headers=headers, body=req_body),
        response=ResponseRecord(
            status=status,
            reason=reason,
            headers=[
                ("Content-Type", content_type),
                *_COMMON_RESP,
                *(resp_headers or []),
            ],
            body=body,
            body_size=len(body.encode("utf-8", "surrogatepass")),
            final_url=url,
            elapsed_ms=elapsed_ms,
        ),
        attempts=1,
        started_at=T0,
        wall_ms=elapsed_ms + 3,
    )


def _f(**kw: Any) -> Finding:
    kw.setdefault("detected_at", T0 + timedelta(seconds=30))
    return Finding(**kw)


def sample_findings() -> list[Finding]:
    """Sixteen realistic findings covering every severity and confidence."""
    passwd = (
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    )
    sql_error = (
        '{"error": "Internal Server Error", "detail": "(1064, \\"You have an error in your SQL '
        "syntax; check the manual that corresponds to your MySQL server version for the right "
        "syntax to use near '''1''' at line 1\\\")\"}"
    )
    xss_payload = '<script>alert("ck-7f3a")</script>'
    xss_html = (
        "<!doctype html><html><head><title>Search</title></head><body>"
        "<h1>Results</h1><p>No products found for <b>"
        + xss_payload
        + "</b></p></body></html>"
    )
    stack = (
        'Traceback (most recent call last):\n  File "/srv/app/views/products.py", line 88, in list_products\n'
        '    rows = db.execute(f"SELECT * FROM products ORDER BY {sort}")\n'
        'sqlite3.OperationalError: unrecognized token: "\'"\n'
    )
    login_body = json.dumps(
        {"email": "kitten@petshop.example", "password": REAL_PASSWORD}
    )
    return [
        _f(
            rule_id="cmdi.output",
            title="OS command injection",
            category="injection",
            severity=Severity.CRITICAL,
            confidence=Confidence.CERTAIN,
            description=(
                "The `host` field is passed to a shell. The injected command printed the "
                "marker `ck1337` (7×191), proving arbitrary command execution on the server."
            ),
            method="POST",
            path="/api/v1/tools/ping",
            parameter="/host",
            location=ParamLocation.BODY,
            payload="127.0.0.1;echo ck$((7*191))",
            evidence=Evidence(
                summary="Command output marker ck1337 appeared in the response and not in the baseline.",
                matched=["ck1337"],
                exchanges=[
                    make_exchange(
                        "POST",
                        "/api/v1/tools/ping",
                        req_body=json.dumps(
                            {"host": "127.0.0.1;echo ck$((7*191))", "count": 1}
                        ),
                        resp_body={
                            "output": "PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.\n64 bytes from "
                            "127.0.0.1: icmp_seq=1 ttl=64 time=0.04 ms\nck1337\n"
                        },
                        ex_id="ex-cmdi",
                        spec=RequestSpec(
                            method="POST",
                            path="/api/v1/tools/ping",
                            body=JsonBody(
                                value={
                                    "host": "127.0.0.1;echo ck$((7*191))",
                                    "count": 1,
                                }
                            ),
                        ),
                    )
                ],
            ),
            remediation=(
                "Never build shell commands from user input. Use a library call or "
                "`subprocess.run([...], shell=False)` with a strict allow-list for `host`."
            ),
            references=[
                "https://owasp.org/www-community/attacks/Command_Injection",
                "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
            ],
            cwe=["CWE-78"],
            owasp=["A03:2021", "API8:2023"],
            profile_id="command-injection",
        ),
        _f(
            rule_id="jwt.alg_none",
            title="JWT with alg=none accepted",
            category="authentication",
            severity=Severity.CRITICAL,
            confidence=Confidence.CERTAIN,
            description=(
                "The API accepted an unsigned token (`alg: none`) whose claims were changed to "
                "`role: admin`. Anyone can forge tokens for any user."
            ),
            method="GET",
            path="/api/v1/me",
            parameter="Authorization",
            location=ParamLocation.HEADER,
            payload=FORGED_JWT,
            evidence=Evidence(
                summary="Forged unsigned token returned 200 with the admin profile.",
                matched=['"role": "admin"'],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/me",
                        identity=None,
                        req_headers=[("Authorization", f"Bearer {FORGED_JWT}")],
                        resp_body={
                            "id": 1,
                            "email": "admin@petshop.example",
                            "role": "admin",
                        },
                        ex_id="ex-jwt",
                    )
                ],
            ),
            remediation="Pin the accepted algorithms (e.g. `RS256`) when verifying tokens and reject `none`.",
            references=["https://portswigger.net/web-security/jwt"],
            cwe=["CWE-347"],
            owasp=["API2:2023"],
            profile_id="jwt-attacks",
        ),
        _f(
            rule_id="sqli.error",
            title="SQL injection (error-based)",
            category="injection",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description=(
                "A single quote in the `id` path parameter triggers a MySQL syntax error that is "
                "absent from the baseline response."
            ),
            method="GET",
            path="/api/v1/users/{id}",
            parameter="id",
            location=ParamLocation.PATH,
            payload="1'",
            evidence=Evidence(
                summary="MySQL error signature present after the payload, absent in the baseline.",
                matched=["You have an error in your SQL syntax"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/users/1%27",
                        status=500,
                        reason="Internal Server Error",
                        resp_body=sql_error,
                        ex_id="ex-sqli",
                    )
                ],
                baseline=make_exchange(
                    "GET",
                    "/api/v1/users/1",
                    resp_body={
                        "id": 1,
                        "name": "Mittens",
                        "email": "mittens@petshop.example",
                    },
                    ex_id="ex-sqli-base",
                ),
            ),
            remediation="Use parameterised queries everywhere; never concatenate input into SQL.",
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
            ],
            cwe=["CWE-89"],
            owasp=["A03:2021", "API8:2023"],
            profile_id="sql-injection",
        ),
        _f(
            rule_id="bola.cross_user",
            title="Broken object level authorization",
            category="authorization",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description="Identity `user_b` can read order 1001, which belongs to the `default` user.",
            method="GET",
            path="/api/v1/orders/{order_id}",
            parameter="order_id",
            location=ParamLocation.PATH,
            evidence=Evidence(
                summary="user_b received 200 with the same order body the owner received.",
                matched=['"owner_id": 7'],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/orders/1001",
                        identity="user_b",
                        resp_body={
                            "id": 1001,
                            "owner_id": 7,
                            "total": 129.9,
                            "card_last4": "4242",
                        },
                        ex_id="ex-bola",
                    )
                ],
            ),
            remediation="Check that the authenticated user owns (or may access) every object id it requests.",
            references=[
                "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
            ],
            cwe=["CWE-639"],
            owasp=["API1:2023"],
            profile_id="bola",
        ),
        _f(
            rule_id="mass_assignment.persisted",
            title="Mass assignment of privileged field",
            category="authorization",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description="Adding `role` to the sign-up body created an admin account.",
            method="POST",
            path="/api/v1/users",
            parameter="/role",
            location=ParamLocation.BODY,
            payload="admin",
            evidence=Evidence(
                summary="The undeclared field `role=admin` was persisted and echoed back.",
                matched=['"role": "admin"'],
                exchanges=[
                    make_exchange(
                        "POST",
                        "/api/v1/users",
                        req_body=json.dumps(
                            {
                                "email": "ck@petshop.example",
                                "password": REAL_PASSWORD,
                                "role": "admin",
                            }
                        ),
                        status=201,
                        reason="Created",
                        resp_body={
                            "id": 314,
                            "email": "ck@petshop.example",
                            "role": "admin",
                        },
                        ex_id="ex-mass",
                    )
                ],
            ),
            remediation="Bind request bodies to explicit DTOs/allow-lists; never to persistence models.",
            cwe=["CWE-915"],
            owasp=["API3:2023"],
            profile_id="mass-assignment",
        ),
        _f(
            rule_id="path_traversal.file_read",
            title="Path traversal reads local files",
            category="injection",
            severity=Severity.HIGH,
            confidence=Confidence.CERTAIN,
            description="The `name` query parameter is joined to a base directory without normalisation.",
            method="GET",
            path="/api/v1/files",
            parameter="name",
            location=ParamLocation.QUERY,
            payload="../../../../etc/passwd",
            evidence=Evidence(
                summary="/etc/passwd signature in the response.",
                matched=["root:x:0:0:"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/files",
                        query="name=../../../../etc/passwd",
                        resp_body=passwd,
                        content_type="text/plain; charset=utf-8",
                        ex_id="ex-trav",
                    )
                ],
            ),
            remediation="Resolve the path and verify it stays inside the base directory; prefer opaque file ids.",
            cwe=["CWE-22"],
            owasp=["A01:2021"],
            profile_id="path-traversal",
        ),
        _f(
            rule_id="ssti.expression",
            title="Server-side template injection",
            category="injection",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description="The template expression `{{7*1337}}` was evaluated to `9359` by the server.",
            method="GET",
            path="/api/v1/render",
            parameter="greeting",
            location=ParamLocation.QUERY,
            payload="{{7*1337}}",
            evidence=Evidence(
                summary="Product 9359 present in the response, absent in the baseline.",
                matched=["9359"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/render",
                        query="greeting=%7B%7B7*1337%7D%7D",
                        resp_body="<p>Hello 9359!</p>",
                        content_type="text/html; charset=utf-8",
                        ex_id="ex-ssti",
                    )
                ],
            ),
            remediation="Never render user input as a template; pass it as template *data*.",
            cwe=["CWE-1336"],
            owasp=["A03:2021"],
            profile_id="ssti",
        ),
        _f(
            rule_id="auth.missing",
            title="Endpoint accessible without authentication",
            category="authentication",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description="The admin statistics endpoint is declared as secured but answers without credentials.",
            method="GET",
            path="/api/v1/admin/stats",
            evidence=Evidence(
                summary="Unauthenticated request returned 200 with a body 98% similar to the authenticated baseline.",
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/admin/stats",
                        identity=None,
                        resp_body={"users": 1834, "revenue_today": 18234.5},
                        ex_id="ex-auth",
                    )
                ],
            ),
            remediation="Enforce authentication in a central middleware and deny by default.",
            cwe=["CWE-306"],
            owasp=["API2:2023", "API5:2023"],
            profile_id="auth-bypass",
        ),
        _f(
            rule_id="xss.reflected",
            title="Reflected cross-site scripting",
            category="injection",
            severity=Severity.MEDIUM,
            confidence=Confidence.FIRM,
            description="The `q` parameter is reflected unencoded into an HTML page.",
            method="GET",
            path="/search",
            parameter="q",
            location=ParamLocation.QUERY,
            payload=xss_payload,
            evidence=Evidence(
                summary="Canary reflected unencoded in a text/html response.",
                matched=[xss_payload],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/search",
                        query="q=%3Cscript%3Ealert(%22ck-7f3a%22)%3C/script%3E",
                        identity=None,
                        resp_body=xss_html,
                        content_type="text/html; charset=utf-8",
                        ex_id="ex-xss",
                    )
                ],
            ),
            remediation="HTML-encode output by context and add a strict Content-Security-Policy.",
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"
            ],
            cwe=["CWE-79"],
            owasp=["A03:2021"],
            profile_id="xss-reflected",
        ),
        _f(
            rule_id="data.sensitive_fields",
            title="Sensitive fields in API response",
            category="data-exposure",
            severity=Severity.MEDIUM,
            confidence=Confidence.FIRM,
            description="User objects include `password_hash` and `ssn`.",
            method="GET",
            path="/api/v1/users/{id}",
            evidence=Evidence(
                summary="Fields password_hash, ssn present in a JSON response.",
                matched=["password_hash", "ssn"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/users/1",
                        resp_body={
                            "id": 1,
                            "name": "Mittens",
                            "password_hash": "$2b$12$Q9w3x...redacted-in-sample",
                            "ssn": "078-05-1120",
                        },
                        ex_id="ex-pii",
                    )
                ],
            ),
            remediation="Return explicit response schemas; never serialise persistence models directly.",
            cwe=["CWE-200"],
            owasp=["API3:2023"],
        ),
        _f(
            rule_id="cors.wildcard",
            title="CORS allows any origin",
            category="configuration",
            severity=Severity.INFO,
            confidence=Confidence.CERTAIN,
            description="`Access-Control-Allow-Origin: *` without credentials. Fine for public data.",
            method="GET",
            path="/api/v1/products",
            evidence=Evidence(
                summary="Wildcard ACAO header returned for Origin https://evil.example.",
                matched=["Access-Control-Allow-Origin: *"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/products",
                        identity=None,
                        req_headers=[("Origin", "https://evil.example")],
                        resp_headers=[("Access-Control-Allow-Origin", "*")],
                        resp_body=[{"id": 1, "name": "Laser pointer", "price": 9.99}],
                        ex_id="ex-cors",
                    )
                ],
            ),
            remediation="Restrict allowed origins if this endpoint ever serves private data.",
            cwe=["CWE-942"],
            owasp=["API8:2023"],
        ),
        _f(
            rule_id="headers.security_missing",
            title="Security headers missing",
            category="configuration",
            severity=Severity.LOW,
            confidence=Confidence.CERTAIN,
            description="Responses lack `Strict-Transport-Security` and `X-Content-Type-Options`.",
            evidence=Evidence(
                summary="Missing on 15 of 15 endpoints: Strict-Transport-Security, X-Content-Type-Options.",
                matched=["Strict-Transport-Security", "X-Content-Type-Options"],
            ),
            remediation="Add HSTS and `X-Content-Type-Options: nosniff` at the reverse proxy.",
            references=["https://owasp.org/www-project-secure-headers/"],
            cwe=["CWE-693"],
            owasp=["API8:2023"],
        ),
        _f(
            rule_id="cookies.insecure",
            title="Session cookie without Secure/HttpOnly",
            category="configuration",
            severity=Severity.LOW,
            confidence=Confidence.FIRM,
            description="The `session` cookie is missing the `Secure`, `HttpOnly` and `SameSite` attributes.",
            method="POST",
            path="/api/v1/auth/login",
            evidence=Evidence(
                summary="Set-Cookie: session lacks Secure, HttpOnly, SameSite.",
                matched=["Set-Cookie"],
                exchanges=[
                    make_exchange(
                        "POST",
                        "/api/v1/auth/login",
                        identity=None,
                        req_headers=[("Cookie", f"session={REAL_SESSION}; theme=dark")],
                        req_body=login_body,
                        resp_headers=[
                            ("Set-Cookie", f"session={REAL_SESSION}; Path=/")
                        ],
                        resp_body={"ok": True},
                        ex_id="ex-cookie",
                    )
                ],
            ),
            remediation="Set `Secure; HttpOnly; SameSite=Lax` on session cookies.",
            cwe=["CWE-614", "CWE-1004"],
            owasp=["API8:2023"],
        ),
        _f(
            rule_id="errors.stack_trace",
            title="Stack trace disclosed",
            category="information-disclosure",
            severity=Severity.LOW,
            confidence=Confidence.FIRM,
            description="An invalid `sort` value produced a Python traceback with source paths.",
            method="GET",
            path="/api/v1/products",
            parameter="sort",
            location=ParamLocation.QUERY,
            payload="'",
            evidence=Evidence(
                summary="Python traceback in a 500 response.",
                matched=["Traceback (most recent call last)"],
                exchanges=[
                    make_exchange(
                        "GET",
                        "/api/v1/products",
                        query="sort=%27",
                        identity=None,
                        status=500,
                        reason="Internal Server Error",
                        resp_body=stack,
                        content_type="text/plain",
                        ex_id="ex-stack",
                    )
                ],
            ),
            remediation="Return generic error bodies in production and log details server-side.",
            cwe=["CWE-209"],
            owasp=["API8:2023"],
        ),
        _f(
            rule_id="rate_limit.missing",
            title="No rate limiting on login",
            category="resource-consumption",
            severity=Severity.LOW,
            confidence=Confidence.TENTATIVE,
            description="25 rapid failed logins were all answered with 401; no 429 or lockout was observed.",
            method="POST",
            path="/api/v1/auth/login",
            evidence=Evidence(
                summary="25/25 attempts processed within 1.9 s without throttling."
            ),
            remediation="Throttle authentication attempts per account and per IP.",
            cwe=["CWE-307"],
            owasp=["API4:2023"],
        ),
        _f(
            rule_id="banner.server_version",
            title="Server version disclosed",
            category="information-disclosure",
            severity=Severity.INFO,
            confidence=Confidence.CERTAIN,
            description="The `Server` header reveals the web server and its version.",
            method="GET",
            path="/health",
            evidence=Evidence(
                summary="Server: nginx/1.18.0 (Ubuntu)", matched=["nginx/1.18.0"]
            ),
            remediation="Set `server_tokens off;` in nginx.",
            cwe=["CWE-200"],
        ),
    ]


def sample_coverage() -> list[EndpointCoverage]:
    rows = [
        ("GET", "/health", False, 6, 0),
        ("GET", "/api/v1/products", False, 120, 48),
        ("GET", "/api/v1/products/{id}", False, 96, 40),
        ("GET", "/search", False, 88, 36),
        ("POST", "/api/v1/auth/login", False, 142, 52),
        ("GET", "/api/v1/me", True, 64, 22),
        ("GET", "/api/v1/users/{id}", True, 131, 54),
        ("POST", "/api/v1/users", True, 156, 66),
        ("PATCH", "/api/v1/users/{id}", True, 118, 50),
        ("GET", "/api/v1/orders/{order_id}", True, 102, 42),
        ("POST", "/api/v1/tools/ping", True, 109, 46),
        ("GET", "/api/v1/files", True, 97, 40),
        ("GET", "/api/v1/render", True, 91, 38),
        ("GET", "/api/v1/admin/stats", True, 42, 18),
    ]
    out = [
        EndpointCoverage(
            key=f"{m} {p}",
            method=m,
            path=p,
            requires_auth=a,
            requests=r,
            attack_cases=c,
        )
        for m, p, a, r, c in rows
    ]
    out.append(
        EndpointCoverage(
            key="DELETE /api/v1/users/{id}",
            method="DELETE",
            path="/api/v1/users/{id}",
            requires_auth=True,
            skipped_reason="destructive method (non-destructive mode)",
        )
    )
    return out


def sample_result(**overrides: Any) -> ScanResult:
    """A complete, realistic scan result."""
    findings = sample_findings()
    by_sev = {s.value: 0 for s in Severity}
    for f in findings:
        by_sev[f.severity.value] += 1
    data: dict[str, Any] = {
        "id": "20261208-065300-ab12cd",
        "name": "nightly-staging",
        "status": ScanStatus.COMPLETED,
        "target": BASE,
        "spec_source": "examples/demo_api/openapi.yaml",
        "api_title": "Petshop Commerce API",
        "started_at": T0,
        "finished_at": T0 + timedelta(seconds=84.2),
        "tool_version": "1.0.0",
        "config_digest": "9f2c4e1ab37d55e0c1d2",
        "profiles": [
            "sql-injection",
            "xss-reflected",
            "command-injection",
            "path-traversal",
            "ssti",
            "bola",
            "mass-assignment",
            "auth-bypass",
            "jwt-attacks",
            "cors-misconfiguration",
            "security-headers",
        ],
        "coverage": sample_coverage(),
        "findings": findings,
        "stats": ScanStats(
            endpoints=15,
            attack_cases=642,
            requests_sent=1482,
            requests_blocked=12,
            requests_failed=3,
            findings=len(findings),
            by_severity=by_sev,
            duration_s=84.2,
        ),
        "warnings": [
            "The target rate-limited the scan (HTTP 429) 4 times; slowed down to 6.2 req/s.",
            "1 endpoint skipped by the safety policy (non-destructive mode): DELETE /api/v1/users/{id}",
        ],
    }
    data.update(overrides)
    return ScanResult(**data)


def empty_result(**overrides: Any) -> ScanResult:
    """A clean scan: coverage but no findings."""
    return sample_result(
        findings=[],
        warnings=[],
        stats=ScanStats(endpoints=15, requests_sent=980, duration_s=41.0),
        **overrides,
    )


# --------------------------------------------------------------------- hostile

XSS = "<script>alert('pwned')</script>"
TEXTAREA = "</textarea><img src=x onerror=alert(1)>"
TEMPLATE = "{{7*7}}{% raw %}${7*7}#{7*7}"
BIDI = "safe‮txt.exe"


def hostile_finding() -> Finding:
    body = (
        f"<html><body>{XSS}{TEXTAREA}</pre></code></details>{TEMPLATE}<!-- "
        "\x00\x07\x1b[31m ANSI \ud800 lone surrogate‮ reversed -->"
        "<svg/onload=alert(3)></body></html>"
    )
    ex = make_exchange(
        "GET",
        "/x/<script>alert(4)</script>",
        query="q=" + XSS,
        req_headers=[
            ("X-Evil", '"><script>alert(5)</script>'),
            ("Cookie", "session=abc; x=<b>"),
        ],
        resp_headers=[("X-Reflect", "<iframe src=javascript:alert(6)>")],
        resp_body=body,
        content_type="text/html",
        ex_id="ex-hostile",
    )
    return Finding(
        rule_id='x"><script>alert(7)</script>',
        title=f"<img src=x onerror=alert(8)> {TEMPLATE} {BIDI}",
        category="</textarea><script>alert(9)</script>",
        severity=Severity.HIGH,
        confidence=Confidence.FIRM,
        description=f"Desc {XSS} {TEMPLATE} `code {XSS}` @octocat [link](javascript:alert(10))",
        method="GET",
        path="/x/<script>alert(4)</script>",
        parameter='q"><svg onload=alert(11)>',
        location=ParamLocation.QUERY,
        payload=f"{XSS}{TEXTAREA}{TEMPLATE}```\n| pipe |",
        evidence=Evidence(
            summary=f"Summary {XSS} {TEMPLATE}",
            matched=[XSS, "<svg/onload=alert(3)>"],
            exchanges=[ex],
        ),
        remediation=f"Fix {XSS} ```` fences ````",
        references=[
            "javascript:alert(12)",
            "data:text/html,<script>alert(13)</script>",
            "https://ok.example/ref?a=<b>",
            " vbscript:msgbox(1)",
        ],
        cwe=["<svg onload=alert(14)>", "CWE-79"],
        owasp=['"><script>alert(15)</script>', "API8:2023"],
        profile_id="<b>profile</b>",
        tags=["<i>tag</i>"],
        detected_at=T0,
    )


def hostile_result() -> ScanResult:
    return sample_result(
        id="../../etc/<script>",
        name="<script>alert(16)</script>",
        target="https://evil.example/<script>alert(17)</script>",
        api_title="</title><script>alert(18)</script>",
        spec_source="https://evil.example/spec.json?<script>",
        findings=[hostile_finding()],
        coverage=[
            EndpointCoverage(
                key="GET /x/<script>",
                method="GET<script>",
                path="/x/<script>alert(19)</script>",
                skipped_reason="<b>skip</b>",
            )
        ],
        profiles=["<script>alert(20)</script>"],
        warnings=[f"warn {XSS}"],
        errors=[f"err {TEXTAREA}"],
        tool_version='1.0"><script>alert(21)</script>',
    )
