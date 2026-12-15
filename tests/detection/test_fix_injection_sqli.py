"""Regression tests for the SQL / NoSQL injection oracles (review findings).

* error-based SQLi must not fire on constraint / type errors that bound
  parameters raise (unique-key collisions of a replayed create body, PDO type
  errors), nor on errors a benign control also produces or that do not
  reproduce; it still fires on real parser errors;
* the boolean SQLi / NoSQLi differential must never read a quota (429), a
  gateway error (502-504), an expired token (401) or a WAF block (403) as the
  "false" branch, and must find classic blind SQLi in numeric parameters, path
  parameters and list endpoints (context-preserving ``append`` probes);
* the signature matchers and the body comparison stay fast on hostile
  multi-megabyte input.

Requests go through the real :class:`HttpExecutor` (``httpx.MockTransport``)
with a virtual clock, so ``Retry-After: 3600`` never blocks the test.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable, Sequence
from typing import Any

import httpx
import pytest
from conftest import (
    make_config,
    make_endpoint,
    point,
    profile,
    query_value,
    request_body_json,
)

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection import signatures as sig
from chaos_kitten.detection.active.differential import (
    body_similarity,
    strip_reflections,
)
from chaos_kitten.detection.active.nosqli import NosqliCheck
from chaos_kitten.detection.active.sqli import SqliCheck
from chaos_kitten.detection.base import ActiveCheck, CheckContext
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import (
    Exchange,
    JsonBody,
    RequestRecord,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter

Handler = Callable[[httpx.Request], httpx.Response]


class _VirtualClock:
    """Monotonic clock + sleep that never really wait (Retry-After: 3600 is instant)."""

    def __init__(self) -> None:
        self.t = 1000.0

    def now(self) -> float:
        return self.t

    async def sleep(self, seconds: float) -> None:
        self.t += max(0.0, seconds)


async def run_check(
    check: ActiveCheck,
    handler: Handler,
    *,
    endpoint: Endpoint,
    base_request: RequestSpec,
    point_: InjectionPoint | None,
    profile_id: str,
    intensity: str = "medium",
    config: ChaosKittenConfig | None = None,
    identities: Sequence[str] = ("default",),
) -> list[Finding]:
    config = config or make_config()
    clock = _VirtualClock()
    executor = HttpExecutor(
        config,
        transport=httpx.MockTransport(handler),
        clock=clock.now,
        sleep=clock.sleep,
    )
    await executor.__aenter__()
    try:
        ctx = CheckContext(
            config=config,
            surface=ApiSurface(endpoints=[endpoint]),
            send=executor.send,
            intensity=intensity,  # type: ignore[arg-type]
            identities=tuple(identities),
            send_burst=executor.send_burst,
        )
        ctx.baselines[endpoint.key] = await executor.send(base_request)
        prof = profile(profile_id)
        case = AttackCase(
            id="case-fix",
            profile_id=prof.id,
            check=check.id,
            endpoint_key=endpoint.key,
            injection=point_,
            base_request=base_request,
        )
        return await check.run(case, endpoint, prof, ctx)
    finally:
        await executor.aclose()


def jresp(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        text=json.dumps(payload),
        headers={"content-type": "application/json", **headers},
    )


def rule_ids(findings: list[Finding]) -> list[str]:
    return [f.rule_id for f in findings]


# ------------------------------------------------------------------ signatures


@pytest.mark.parametrize(
    ("text", "engine"),
    [
        (
            "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
            "MySQL",
        ),
        ("Unknown column 'ckx' in 'where clause'", "MySQL"),
        ('ERROR:  unterminated quoted string at or near "\'"', "PostgreSQL"),
        ('ERROR: column "ckx" does not exist', "PostgreSQL"),
        (
            "Unclosed quotation mark after the character string ''.",
            "Microsoft SQL Server",
        ),
        ("Incorrect syntax near 'x'.", "Microsoft SQL Server"),
        ("ORA-01756: quoted string not properly terminated", "Oracle"),
        ("ORA-00933: SQL command not properly ended", "Oracle"),
        ('sqlite3.OperationalError: near "\'": syntax error', "SQLite"),
        ('sqlite3.OperationalError: unrecognized token: "\'"', "SQLite"),
        ("SQLSTATE[42000]: Syntax error or access violation: 1064", "generic SQL"),
        (
            "org.hibernate.exception.SQLGrammarException: could not extract ResultSet",
            "generic SQL",
        ),
    ],
)
def test_syntax_signatures_match_parser_errors(text: str, engine: str) -> None:
    assert engine in {h.label for h in sig.find_sql_syntax_errors(text)}


@pytest.mark.parametrize(
    "text",
    [
        "(sqlite3.IntegrityError) UNIQUE constraint failed: users.email",
        "sqlite3.IntegrityError: datatype mismatch",
        "SQLSTATE[23000]: Integrity constraint violation: 1062 Duplicate entry 'a@b.c' for key 'users_email_unique'",
        "SQLSTATE[HY000]: General error: 1366 Incorrect integer value: ''' for column 'quantity' at row 1",
        "ORA-00001: unique constraint (APP.UK_EMAIL) violated",
        "ORA-01722: invalid number",
        'ERROR: invalid input syntax for type integer: "\'"',
        'ERROR: duplicate key value violates unique constraint "users_email_key"',
        "PG::UniqueViolation: ERROR:  duplicate key value violates unique constraint",
        "Conversion failed when converting the varchar value ''' to data type int.",
        "org.hibernate.exception.ConstraintViolationException: could not execute statement",
        'sqlite3.OperationalError: fts5: syntax error near """',
        "Violation of UNIQUE KEY constraint 'UQ_users_email'. [SQL Server]",
    ],
)
def test_syntax_signatures_ignore_constraint_and_type_errors(text: str) -> None:
    assert sig.find_sql_syntax_errors(text) == []


def test_find_sql_errors_still_identifies_the_engine_of_any_db_error() -> None:
    # Engine identification is unchanged (and documented as NOT injection proof).
    labels = {
        h.label
        for h in sig.find_sql_errors(
            "(sqlite3.IntegrityError) UNIQUE constraint failed"
        )
    }
    assert "SQLite" in labels


@pytest.mark.parametrize(
    "text",
    [
        "MongoServerError: unknown operator: $foo",
        "MongoError: $where is not allowed in this context",
        "can't canonicalize query: BadValue unknown top level operator: $ne",
        '{"error":"query_parse_error","reason":"Invalid selector"}',
    ],
)
def test_nosql_query_errors_match_operator_parsing(text: str) -> None:
    assert sig.find_nosql_query_errors(text)


@pytest.mark.parametrize(
    "text",
    [
        "MongoServerError: E11000 duplicate key error collection: app.users index: email_1 dup key",
        'CastError: Cast to ObjectId failed for value "{ \'$ne\': null }" at path "_id"',
        "ValidationError: name: Cast to string failed for value",
    ],
)
def test_nosql_query_errors_ignore_duplicate_key_and_cast_errors(text: str) -> None:
    assert sig.find_nosql_query_errors(text) == []


_HOSTILE_SIZE = 2 * 1024 * 1024
_HOSTILE_UNITS = [
    "a",
    "'",
    "SQL syntax ",
    'near "',
    "Unknown column '",
    "org.hibernate.",
    "Dynamic SQL Error",
    "Warning mysqli_",
    "PostgreSQL ",
    "CastError:",
    "unknown operator: $",
    "SQLSTATE[42",
    "ORA-0",
]


@pytest.mark.parametrize("unit", _HOSTILE_UNITS)
def test_signature_matchers_are_fast_on_hostile_2mib_input(unit: str) -> None:
    text = unit * (_HOSTILE_SIZE // len(unit) + 1)
    for matcher in (
        sig.find_sql_errors,
        sig.find_sql_syntax_errors,
        sig.find_nosql_errors,
        sig.find_nosql_query_errors,
    ):
        started = time.perf_counter()
        matcher(text)
        assert time.perf_counter() - started < 0.5, (matcher.__name__, unit)


def test_signature_matchers_still_see_an_error_at_the_end_of_a_huge_page() -> None:
    page = "<p>" + "x" * (3 * 1024 * 1024) + "</p>You have an error in your SQL syntax"
    assert sig.find_sql_syntax_errors(page)


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("a" * _HOSTILE_SIZE, "a" * (_HOSTILE_SIZE - 1) + "b"),
        ("ab" * (_HOSTILE_SIZE // 2), "ba" * (_HOSTILE_SIZE // 2)),
        ("a " * (_HOSTILE_SIZE // 2), "a  " * (_HOSTILE_SIZE // 3)),
        ('{"x":1}' * (_HOSTILE_SIZE // 7), '{"x":2}' * (_HOSTILE_SIZE // 7)),
    ],
)
def test_body_comparison_is_fast_on_hostile_2mib_input(a: str, b: str) -> None:
    started = time.perf_counter()
    body_similarity(a, b)
    strip_reflections(a, ["' OR '1'='1'-- -", "a" * 64, '{"x":1}'])
    assert time.perf_counter() - started < 0.5


# ------------------------------------------------------------- error-based SQLi


def _users_api() -> Handler:
    """SAFE parameterised create with a UNIQUE email; leaks the driver message."""
    db = sqlite3.connect(":memory:")
    db.execute(
        "create table users(id integer primary key, email text unique not null, name text)"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        data = request_body_json(request) or {}
        try:
            cur = db.execute(
                "insert into users(email, name) values (?, ?)",
                (str(data.get("email")), str(data.get("name"))),
            )
            return jresp({"id": cur.lastrowid, "email": data.get("email")}, 201)
        except sqlite3.Error as exc:  # SQLAlchemy-style "(sqlite3.IntegrityError) ..."
            return jresp(
                {"error": f"({type(exc).__module__}.{type(exc).__name__}) {exc}"}, 500
            )

    return handler


async def test_sqli_error_no_fp_on_unique_constraint_of_replayed_create_body() -> None:
    findings = await run_check(
        SqliCheck(),
        _users_api(),
        endpoint=make_endpoint("POST", "/users"),
        base_request=RequestSpec(
            method="POST",
            path="/users",
            body=JsonBody(value={"email": "u@example.com", "name": "kit"}),
        ),
        point_=point("body", "/name"),
        profile_id="sqli",
    )
    assert findings == []


async def test_sqli_error_no_fp_on_bound_parameter_type_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        qty = str((request_body_json(request) or {}).get("quantity"))
        if not qty.lstrip("-").isdigit():
            return jresp(
                {
                    "message": "SQLSTATE[HY000]: General error: 1366 Incorrect integer value: "
                    f"'{qty}' for column 'quantity' at row 1 (SQL: insert into `orders` values (?, ?))",
                    "exception": "Illuminate\\Database\\QueryException",
                },
                500,
            )
        return jresp({"id": 1, "quantity": int(qty)}, 201)

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("POST", "/orders"),
        base_request=RequestSpec(
            method="POST",
            path="/orders",
            body=JsonBody(value={"sku": "ABC-1", "quantity": 1}),
        ),
        point_=point("body", "/quantity", json_type="integer"),
        profile_id="sqli",
    )
    assert findings == []


async def test_sqli_error_no_fp_when_benign_control_raises_the_same_error() -> None:
    # A broken endpoint: ANY value other than the documented one breaks its query.
    def handler(request: httpx.Request) -> httpx.Response:
        if query_value(request, "q") != "cats":
            return jresp({"error": 'ERROR: syntax error at or near "FROM"'}, 500)
        return jresp({"results": ["cat food"]})

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert [f for f in findings if f.rule_id == "sqli.error"] == []


async def test_sqli_error_no_fp_when_the_error_does_not_reproduce() -> None:
    seen = {"errors": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if "'" in (query_value(request, "q") or "") and seen["errors"] == 0:
            seen["errors"] += 1  # a one-off glitch, never again
            return jresp({"error": "You have an error in your SQL syntax"}, 500)
        return jresp({"results": []})

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert [f for f in findings if f.rule_id == "sqli.error"] == []


def _products_db() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.executescript(
        "create table products(id integer primary key, name text, price real);"
        "insert into products(name, price) values "
        "('laptop',999),('mouse',19),('keyboard',49),('monitor',199),('webcam',59);"
        "create table users(id integer primary key, username text, password text);"
        "insert into users(username, password) values ('admin','s3cret'),('alice','pw');"
    )
    return db


def _vulnerable_api(*, leak_errors: bool) -> Handler:
    """Real SQLite with f-string queries (the classic vulnerable shapes)."""
    db = _products_db()

    def fail(exc: Exception) -> httpx.Response:
        if leak_errors:
            return jresp(
                {"error": f"{type(exc).__module__}.{type(exc).__name__}: {exc}"}, 500
            )
        return jresp({"error": "internal server error"}, 500)  # production: suppressed

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        try:
            if path == "/products":
                pid = query_value(request, "id") or ""
                row = db.execute(
                    f"select id,name,price from products where id = {pid}"
                ).fetchone()
                return (
                    jresp({"id": row[0], "name": row[1]})
                    if row
                    else jresp({"error": "not found"}, 404)
                )
            if path.startswith("/items/"):
                pid = httpx.URL(str(request.url)).path.rsplit("/", 1)[1]
                from urllib.parse import unquote

                row = db.execute(
                    f"select id,name,price from products where id = {unquote(pid)}"
                ).fetchone()
                return (
                    jresp({"id": row[0], "name": row[1]})
                    if row
                    else jresp({"error": "not found"}, 404)
                )
            if path == "/search":
                name = query_value(request, "name") or ""
                rows = db.execute(
                    f"select id,name from products where name = '{name}'"
                ).fetchall()
                return jresp({"results": [{"id": r[0], "name": r[1]} for r in rows]})
            if path == "/login":
                body = request_body_json(request) or {}
                row = db.execute(
                    f"select id, username from users where username = '{body.get('username')}' "
                    f"and password = '{body.get('password')}'"
                ).fetchone()
                if row is None:
                    return jresp({"error": "invalid username or password"}, 401)
                return jresp({"token": f"tok-{row[0]}", "user": row[1]})
        # Python < 3.12 raises sqlite3.Warning (not an Error) for "; stacked" queries.
        except (sqlite3.Error, sqlite3.Warning) as exc:
            return fail(exc)
        return jresp({"error": "no route"}, 404)

    return handler


async def test_sqli_error_true_positive_reproduced_and_control_attached() -> None:
    findings = await run_check(
        SqliCheck(),
        _vulnerable_api(leak_errors=True),
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(
            method="GET", path="/search", query=[("name", "mouse")]
        ),
        point_=point("query", "name"),
        profile_id="sqli",
    )
    assert rule_ids(findings) == ["sqli.error"]
    finding = findings[0]
    assert finding.confidence.value == "firm"
    assert "syntax" in finding.description
    assert len(finding.evidence.exchanges) == 2  # attack + benign control


# ------------------------------------------------------------ boolean-based SQLi

_SEARCH = make_endpoint(
    "GET",
    "/products/search",
    parameters=[
        Parameter(name="q", location="query", required=True, schema={"type": "string"})
    ],
)
_SEARCH_BASE = RequestSpec(
    method="GET", path="/products/search", query=[("q", "laptop")], identity=None
)
_PRODUCTS = [
    {"id": i, "name": n}
    for i, n in enumerate(["laptop", "mouse", "keyboard", "monitor"], 1)
]


def _safe_search(q: str) -> httpx.Response:
    hits = [p for p in _PRODUCTS if q.lower() in p["name"]]
    return jresp({"query": q, "results": hits, "count": len(hits)})


@pytest.mark.parametrize("quota", range(4, 30))
async def test_sqli_boolean_no_fp_when_quota_runs_out(quota: int) -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] > quota:
            return jresp(
                {"error": "rate limit exceeded"}, 429, **{"retry-after": "3600"}
            )
        return _safe_search(query_value(request, "q") or "")

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=_SEARCH,
        base_request=_SEARCH_BASE,
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert findings == []


@pytest.mark.parametrize("expires_after", range(3, 24))
async def test_sqli_boolean_no_fp_when_token_expires_mid_test(
    expires_after: int,
) -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] > expires_after:
            return jresp({"error": "token expired"}, 401)
        return _safe_search(query_value(request, "q") or "")

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=_SEARCH,
        base_request=_SEARCH_BASE,
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert findings == []


@pytest.mark.parametrize("status", [502, 503, 504])
@pytest.mark.parametrize("fail_at", range(2, 20))
async def test_sqli_boolean_no_fp_on_a_single_gateway_error(
    status: int, fail_at: int
) -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] == fail_at:
            return jresp({"error": "upstream unavailable"}, status)
        return _safe_search(query_value(request, "q") or "")

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=_SEARCH,
        base_request=_SEARCH_BASE,
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert findings == []


async def test_sqli_boolean_no_fp_when_a_waf_blocks_the_tautology() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.dumps(request_body_json(request) or {})
        if "1'='1" in body or "1=1" in body:
            return jresp({"error": "request blocked"}, 403)  # WAF signature hit
        return jresp({"error": "invalid username or password"}, 401)  # SAFE login

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("POST", "/login"),
        base_request=RequestSpec(
            method="POST",
            path="/login",
            body=JsonBody(value={"username": "alice", "password": "x"}),
        ),
        point_=point("body", "/username"),
        profile_id="sqli",
    )
    assert findings == []


async def test_sqli_boolean_no_fp_on_a_safe_search_that_echoes_its_input() -> None:
    findings = await run_check(
        SqliCheck(),
        lambda request: _safe_search(query_value(request, "q") or ""),
        endpoint=_SEARCH,
        base_request=_SEARCH_BASE,
        point_=point("query", "q"),
        profile_id="sqli",
        intensity="high",
    )
    assert findings == []


@pytest.mark.parametrize("intensity", ["low", "medium", "high"])
@pytest.mark.parametrize(
    ("endpoint", "base", "pt"),
    [
        (
            make_endpoint(
                "GET",
                "/products",
                parameters=[
                    Parameter(name="id", location="query", schema={"type": "integer"})
                ],
            ),
            RequestSpec(
                method="GET", path="/products", query=[("id", "2")], identity=None
            ),
            point("query", "id", json_type="integer"),
        ),
        (
            make_endpoint(
                "GET",
                "/items/{id}",
                parameters=[
                    Parameter(
                        name="id",
                        location="path",
                        required=True,
                        schema={"type": "integer"},
                    )
                ],
            ),
            RequestSpec(
                method="GET", path="/items/{id}", path_params={"id": "2"}, identity=None
            ),
            point("path", "id", json_type="integer"),
        ),
        (
            make_endpoint(
                "GET",
                "/search",
                parameters=[
                    Parameter(name="name", location="query", schema={"type": "string"})
                ],
            ),
            RequestSpec(
                method="GET", path="/search", query=[("name", "mouse")], identity=None
            ),
            point("query", "name"),
        ),
    ],
    ids=["numeric-query", "numeric-path", "string-list"],
)
async def test_sqli_boolean_finds_blind_sqli_with_suppressed_errors(
    intensity: str, endpoint: Endpoint, base: RequestSpec, pt: InjectionPoint
) -> None:
    findings = await run_check(
        SqliCheck(),
        _vulnerable_api(leak_errors=False),
        endpoint=endpoint,
        base_request=base,
        point_=pt,
        profile_id="sqli",
        intensity=intensity,
    )
    assert rule_ids(findings) == ["sqli.boolean"]
    finding = findings[0]
    assert finding.confidence.value == "firm"
    assert 2 <= len(finding.evidence.exchanges) <= 3
    # Context-preserving: the true probe carries the original value.
    sent = finding.evidence.exchanges[0].request
    assert sent is not None and ("2" in sent.url or "mouse" in sent.url)


async def test_sqli_boolean_finds_login_auth_bypass_with_suppressed_errors() -> None:
    findings = await run_check(
        SqliCheck(),
        _vulnerable_api(leak_errors=False),
        endpoint=make_endpoint("POST", "/login"),
        base_request=RequestSpec(
            method="POST",
            path="/login",
            body=JsonBody(value={"username": "alice", "password": "wrong"}),
        ),
        point_=point("body", "/username"),
        profile_id="sqli",
    )
    assert rule_ids(findings) == ["sqli.boolean"]


async def test_sqli_boolean_still_finds_blind_sqli_on_a_rate_limited_api_with_headroom() -> (
    None
):
    inner = _vulnerable_api(leak_errors=False)
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] > 500:
            return jresp({"error": "rate limit exceeded"}, 429)
        return inner(request)

    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("GET", "/products"),
        base_request=RequestSpec(
            method="GET", path="/products", query=[("id", "2")], identity=None
        ),
        point_=point("query", "id", json_type="integer"),
        profile_id="sqli",
    )
    assert rule_ids(findings) == ["sqli.boolean"]


# --------------------------------------------------------------- time-based SQLi


async def _run_with_fake_timing(
    slow: Callable[[str], bool],
) -> tuple[list[Finding], list[str]]:
    """Run SqliCheck at high intensity against a fake sender that reports latency."""
    sent: list[str] = []
    endpoint = make_endpoint("GET", "/products")
    base = RequestSpec(
        method="GET", path="/products", query=[("id", "2")], identity=None
    )

    async def send(spec: RequestSpec) -> Exchange:
        value = dict(spec.query).get("id", "")
        sent.append(value)
        elapsed = 5300.0 if slow(value) else 12.0
        return Exchange(
            spec=spec,
            request=RequestRecord(
                method=spec.method, url=f"http://target.test/products?id={value}"
            ),
            response=ResponseRecord(
                status=200,
                headers=[("content-type", "application/json")],
                body='{"id": 2, "name": "mouse"}',
                elapsed_ms=elapsed,
            ),
        )

    ctx = CheckContext(
        config=make_config(),
        surface=ApiSurface(endpoints=[endpoint]),
        send=send,
        intensity="high",
    )
    ctx.baselines[endpoint.key] = await send(base)
    prof = profile("sqli")
    case = AttackCase(
        id="case-time",
        profile_id=prof.id,
        check="sqli",
        endpoint_key=endpoint.key,
        injection=point("query", "id", json_type="integer"),
        base_request=base,
    )
    return await SqliCheck().run(case, endpoint, prof, ctx), sent


async def test_sqli_time_based_appends_and_payloads_and_needs_a_fast_control() -> None:
    findings, sent = await _run_with_fake_timing(lambda v: "SLEEP(5)" in v)
    assert rule_ids(findings) == ["sqli.time"]
    assert findings[0].payload == " AND SLEEP(5)"
    assert "2 AND SLEEP(5)" in sent and "2 AND SLEEP(0)" in sent
    # Never the per-row "OR SLEEP" form, never a replaced (context-breaking) value.
    assert not any(
        " OR SLEEP" in v.upper() or v.startswith("' OR") and "SLEEP" in v for v in sent
    )


async def test_sqli_time_based_no_fp_on_an_endpoint_that_is_always_slow() -> None:
    findings, _ = await _run_with_fake_timing(lambda v: True)
    assert findings == []


# ------------------------------------------------------------------------ NoSQLi

_LOGIN = make_endpoint("POST", "/login")
_LOGIN_BASE = RequestSpec(
    method="POST",
    path="/login",
    body=JsonBody(value={"username": "alice", "password": "x"}),
)


@pytest.mark.parametrize("quota", range(1, 16))
async def test_nosqli_no_fp_on_a_rate_limited_passwordless_login(quota: int) -> None:
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        if state["n"] > quota:
            return jresp({"error": "too many attempts"}, 429, **{"retry-after": "900"})
        return jresp({"ok": True, "message": "check your email for a login link"})

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert findings == []


async def test_nosqli_no_fp_on_duplicate_key_errors_of_a_replayed_create_body() -> None:
    emails: set[str] = set()

    def handler(request: httpx.Request) -> httpx.Response:
        body = request_body_json(request) or {}
        email = json.dumps(body.get("email"))
        if email in emails:
            return jresp(
                {
                    "error": "MongoServerError: E11000 duplicate key error collection: app.users "
                    f"index: email_1 dup key: {{ email: {email} }}"
                },
                500,
            )
        emails.add(email)
        return jresp({"id": len(emails)}, 201)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=make_endpoint("POST", "/signup"),
        base_request=RequestSpec(
            method="POST",
            path="/signup",
            body=JsonBody(value={"email": "a@b.test", "name": "kit"}),
        ),
        point_=point("body", "/name"),
        profile_id="nosqli",
    )
    assert findings == []


async def test_nosqli_no_fp_on_cast_errors_of_a_validating_handler() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        value = (request_body_json(request) or {}).get("username")
        if not isinstance(value, str):
            return jresp(
                {
                    "error": f"CastError: Cast to ObjectId failed for value {json.dumps(value)}"
                },
                400,
            )
        return jresp({"error": "invalid credentials"}, 401)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert findings == []


async def test_nosqli_error_true_positive_on_a_query_parser_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        value = (request_body_json(request) or {}).get("username")
        if isinstance(value, dict):
            op = next(iter(value), "")
            return jresp({"error": f"MongoServerError: unknown operator: {op}"}, 500)
        return jresp({"error": "invalid credentials"}, 401)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert rule_ids(findings) == ["nosqli.error"]


async def test_nosqli_operator_true_positive_is_reproduced_against_a_control() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        user = (request_body_json(request) or {}).get("username")
        if isinstance(user, dict) and "$ne" in user:
            return jresp({"token": "sess", "user": "admin"})
        return jresp({"error": "invalid credentials"}, 401)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert rule_ids(findings) == ["nosqli.operator"]
    assert len(findings[0].evidence.exchanges) == 3
    assert findings[0].payload == '{"$ne": null}'


# ------------------------------------------------------- request economy


def _counting(handler: Handler) -> tuple[Handler, list[str]]:
    seen: list[str] = []

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(query_value(request, "q") or "")
        return handler(request)

    return wrapped, seen


async def test_inert_input_skips_the_boolean_probes() -> None:
    """Every error payload (tautologies included) answered like the baseline."""
    handler, seen = _counting(lambda request: jresp({"error": "not found"}, 404))
    findings = await run_check(
        SqliCheck(),
        handler,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert findings == []
    # The baseline plus one request per error payload; no recheck, no probes.
    assert len(seen) == 1 + 10
    assert not any(v.startswith("cats'") for v in seen)  # no appended AND probe


async def test_an_input_that_changes_the_answer_still_gets_the_boolean_probes() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        q = query_value(request, "q") or ""
        return jresp({"results": [q[:3]] if q.isalnum() else []})

    counted, seen = _counting(handler)
    await run_check(
        SqliCheck(),
        counted,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert any(v.startswith("cats'") for v in seen)  # appended AND probes ran


async def test_the_error_phase_control_is_reused_by_the_boolean_phase() -> None:
    """A request-shape error (every changed value errors) costs one control only."""

    def handler(request: httpx.Request) -> httpx.Response:
        q = query_value(request, "q") or ""
        if q == "cats":
            return jresp({"results": ["cats"]})
        return jresp({"error": 'near "x": syntax error', "results": []}, 200)

    counted, seen = _counting(handler)
    findings = await run_check(
        SqliCheck(),
        counted,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert [f for f in findings if f.rule_id == "sqli.error"] == []
    controls = [v for v in seen if v.startswith("ck")]
    assert len(controls) == 1


async def test_an_endpoint_that_only_echoes_its_input_is_inert() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        q = query_value(request, "q") or ""
        return jresp({"message": f"No results for {q}."})

    counted, seen = _counting(handler)
    findings = await run_check(
        SqliCheck(),
        counted,
        endpoint=make_endpoint("GET", "/search"),
        base_request=RequestSpec(method="GET", path="/search", query=[("q", "cats")]),
        point_=point("query", "q"),
        profile_id="sqli",
    )
    assert findings == []
    assert len(seen) == 1 + 10


async def test_nosqli_skips_the_differential_when_true_answers_like_the_control() -> (
    None
):
    sent: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((request_body_json(request) or {}).get("username"))
        return jresp({"error": "invalid credentials"}, 401)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert findings == []
    # Baseline, the 7 profile operators and the control; no true/false round.
    assert len(sent) == 1 + 7 + 1
    assert sent.count({"$ne": None}) == 1 and {"$in": []} not in sent


async def test_nosqli_operator_differential_is_still_found() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        value = (request_body_json(request) or {}).get("username")
        if isinstance(value, dict) and "$ne" in value:
            return jresp({"ok": True, "user": "admin"})
        return jresp({"error": "invalid credentials"}, 401)

    findings = await run_check(
        NosqliCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("body", "/username"),
        profile_id="nosqli",
    )
    assert [f.rule_id for f in findings] == ["nosqli.operator"]
