"""Authentication, Host/Origin/body-size guards, security headers and error masking."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import AsyncIterator
from typing import Any

import pytest
from starlette.datastructures import Headers

from chaos_kitten.server.security import (
    CONTENT_SECURITY_POLICY,
    bearer_token,
    query_token,
    split_host_header,
    tokens_match,
)
from tests.server._support import SPEC_TEXT, TARGET, asgi_request
from tests.server.conftest import TOKEN, Harness, HarnessFactory

SCAN_BODY = {"target": TARGET, "spec_content": SPEC_TEXT}


def assert_security_headers(headers: Any) -> None:
    assert headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["x-frame-options"] == "DENY"


def test_dashboard_csp_allows_exactly_the_report_script() -> None:
    """A report opened from the dashboard (pop-up + sandboxed srcdoc frame)
    inherits this policy, so it must allow the report's one inline script by
    hash, and nothing else inline."""
    from chaos_kitten.reporting import render_html
    from chaos_kitten.reporting.html import report_script_digest
    from tests.reporting.samples import sample_result

    directives = dict(
        part.strip().split(" ", 1)
        for part in CONTENT_SECURITY_POLICY.split(";")
        if part.strip()
    )
    digest = report_script_digest()
    assert directives["script-src"] == f"'self' 'sha256-{digest}'"
    # ... and the report's embedded typeface.
    assert directives["font-src"] == "'self' data:"
    assert directives["default-src"] == "'self'"
    assert "'unsafe-inline'" not in directives["script-src"]
    assert "'unsafe-eval'" not in CONTENT_SECURITY_POLICY
    # the digest is the one of the script the rendered report really contains
    html = render_html(sample_result())
    scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
    assert len(scripts) == 1
    actual = base64.b64encode(hashlib.sha256(scripts[0].encode()).digest()).decode()
    assert actual == digest
    assert f"sha256-{digest}" in html  # and its own <meta> policy allows it


@pytest.fixture
async def secured(make_harness: HarnessFactory) -> Harness:
    return await make_harness(token=TOKEN)


# -------------------------------------------------------------------- auth


async def test_no_token_means_open_api(harness: Harness) -> None:
    response = await harness.client.get("/api/v1/scans")
    assert response.status_code == 200
    info = (await harness.client.get("/api/v1/info")).json()
    assert info["auth_required"] is False


@pytest.mark.parametrize(
    "authorization",
    [
        None,
        "",
        "Bearer",
        "Bearer wrong-token",
        f"Bearer {TOKEN}x",
        f"Bearer {TOKEN[:-1]}",
        f"Basic {TOKEN}",
        TOKEN,
        f"Token {TOKEN}",
    ],
)
async def test_token_required_on_every_api_route(
    secured: Harness, authorization: str | None
) -> None:
    headers = {} if authorization is None else {"Authorization": authorization}
    for method, path in (
        ("GET", "/api/v1/scans"),
        ("GET", "/api/v1/info"),
        ("GET", "/api/v1/profiles"),
        ("GET", "/api/v1/config/defaults"),
        ("POST", "/api/v1/specs/preview"),
        ("GET", "/api/v1/scans/x/report"),
        ("GET", "/api/v1/nope"),
        ("GET", "/api/v1/openapi.json"),
    ):
        response = await secured.client.request(method, path, headers=headers)
        assert response.status_code == 401, (method, path)
        body = response.json()
        assert body["error"]["code"] == "unauthorized"
        assert response.headers["www-authenticate"].startswith("Bearer")
        assert_security_headers(response.headers)


async def test_scan_submission_requires_the_token(secured: Harness) -> None:
    response = await secured.client.post("/api/v1/scans", json=SCAN_BODY)
    assert response.status_code == 401
    assert secured.engines.engines == []
    assert secured.store.list_scans() == []


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
async def test_valid_token_is_accepted(secured: Harness, scheme: str) -> None:
    headers = {"Authorization": f"{scheme} {TOKEN}"}
    response = await secured.client.get("/api/v1/scans", headers=headers)
    assert response.status_code == 200
    info = (await secured.client.get("/api/v1/info", headers=headers)).json()
    assert info["auth_required"] is True
    created = await secured.client.post(
        "/api/v1/scans", json=SCAN_BODY, headers=headers
    )
    assert created.status_code == 202


async def test_health_is_public(secured: Harness) -> None:
    response = await secured.client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_query_token_only_works_for_the_event_stream(secured: Harness) -> None:
    listing = await secured.client.get("/api/v1/scans", params={"token": TOKEN})
    assert listing.status_code == 401
    report = await secured.client.get("/api/v1/scans/x/report", params={"token": TOKEN})
    assert report.status_code == 401

    events = await secured.client.get(
        "/api/v1/scans/unknown/events", params={"token": TOKEN}
    )
    assert events.status_code == 404  # authorized, then the scan is unknown
    wrong = await secured.client.get(
        "/api/v1/scans/unknown/events", params={"token": "no"}
    )
    assert wrong.status_code == 401
    nested = await secured.client.get(
        "/api/v1/scans/a/events/extra", params={"token": TOKEN}
    )
    assert nested.status_code == 401


@pytest.mark.parametrize("name", ["%74oken", "tok%65n", "TOKEN", "%54OKEN"])
async def test_query_token_name_must_be_literal(secured: Harness, name: str) -> None:
    """Only the literal ``token`` name authenticates: an encoded spelling is refused.

    (The access-log filter masks the literal name; an encoded one must not
    authenticate and then be logged with the token in clear.)
    """
    url = f"/api/v1/scans/unknown/events?{name}={TOKEN}"
    response = await secured.client.get(url)
    assert response.status_code == 401
    literal = await secured.client.get(f"/api/v1/scans/unknown/events?token={TOKEN}")
    assert literal.status_code == 404  # authorized, then the scan is unknown


def test_query_token_parsing() -> None:
    assert query_token(b"after=3&token=a%2Bb+c") == "a+b c"
    assert query_token(b"%74oken=x") is None
    assert query_token(b"token") is None
    assert query_token(b"") is None
    assert query_token(b"token=first&token=second") == "first"


async def test_query_token_is_deprecated_and_logged_once(
    secured: Harness, caplog: pytest.LogCaptureFixture
) -> None:
    """``?token=`` keeps working for old EventSource clients, with one warning."""
    caplog.set_level("WARNING", logger="chaos_kitten.server.security")
    for _ in range(3):
        events = await secured.client.get(
            "/api/v1/scans/unknown/events", params={"token": TOKEN}
        )
        assert events.status_code == 404
    warnings = [r for r in caplog.records if "deprecated" in r.getMessage()]
    assert len(warnings) == 1
    assert TOKEN not in warnings[0].getMessage()
    header = await secured.client.get(
        "/api/v1/scans/unknown/events",
        headers={"Authorization": f"Bearer {TOKEN}", "Last-Event-ID": "3"},
    )
    assert header.status_code == 404  # the header path needs no query token


async def test_dashboard_pages_do_not_need_the_token(secured: Harness) -> None:
    page = await secured.client.get("/")
    assert page.status_code == 200 and "<div id=root>" in page.text
    asset = await secured.client.get("/assets/index-abc123.js")
    assert asset.status_code == 200


def test_bearer_token_parsing() -> None:
    assert bearer_token(Headers({"authorization": "Bearer abc"})) == "abc"
    assert bearer_token(Headers({"authorization": "  bearer   abc  "})) == "abc"
    assert bearer_token(Headers({"authorization": "Basic abc"})) is None
    assert bearer_token(Headers({"authorization": "Bearer "})) is None
    assert bearer_token(Headers({})) is None


def test_tokens_match_is_exact() -> None:
    assert tokens_match("abc", "abc")
    assert not tokens_match("abd", "abc")
    assert not tokens_match("", "abc")
    assert not tokens_match(None, "abc")
    assert tokens_match("ünïcode", "ünïcode")


# -------------------------------------------------------------------- host


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1:8484", "localhost:8484", "LOCALHOST", "[::1]:8484", "127.0.0.1"],
)
async def test_loopback_hosts_are_accepted(harness: Harness, host: str) -> None:
    response = await harness.client.get("/api/v1/health", headers={"Host": host})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "host", ["evil.example", "evil.example:8484", "127.0.0.1.evil.example", "a b", ""]
)
async def test_dns_rebinding_hosts_are_refused(harness: Harness, host: str) -> None:
    response = await asgi_request(
        harness.app, "GET", b"/api/v1/scans", headers=[(b"host", host.encode())]
    )
    assert response.status == 400
    assert response.json()["error"]["code"] == "bad_request"
    assert response.headers["x-content-type-options"] == "nosniff"
    page = await asgi_request(
        harness.app, "GET", b"/", headers=[(b"host", host.encode())]
    )
    assert page.status == 400


async def test_missing_host_header_is_refused(harness: Harness) -> None:
    response = await asgi_request(harness.app, "GET", b"/api/v1/health", headers=[])
    assert response.status == 400


async def test_any_host_is_accepted_with_a_token(secured: Harness) -> None:
    response = await secured.client.get(
        "/api/v1/health", headers={"Host": "kitten.internal:8484"}
    )
    assert response.status_code == 200


async def test_explicit_allowed_hosts(make_harness: HarnessFactory) -> None:
    harness = await make_harness(allowed_hosts=["kitten.lan"])
    ok = await harness.client.get("/api/v1/health", headers={"Host": "kitten.lan:8484"})
    assert ok.status_code == 200
    refused = await harness.client.get("/api/v1/health", headers={"Host": "127.0.0.1"})
    assert refused.status_code == 400


def test_split_host_header() -> None:
    assert split_host_header("Example.COM:8080") == ("example.com", 8080)
    assert split_host_header("[::1]:8484") == ("::1", 8484)
    assert split_host_header("localhost.") == ("localhost", None)
    assert split_host_header("") is None
    assert split_host_header("a/b") is None
    assert split_host_header("user@host") is None
    assert split_host_header("host:99999") is None


# ------------------------------------------------------------------- origin


@pytest.mark.parametrize(
    "origin",
    [
        "http://evil.example",
        "http://127.0.0.1:9999",
        "http://localhost:5173",  # the Vite dev origin is only allowed in dev mode
        "null",
        "file://",
        "not a url",
    ],
)
async def test_cross_site_writes_are_refused(harness: Harness, origin: str) -> None:
    response = await harness.client.post(
        "/api/v1/scans", json=SCAN_BODY, headers={"Origin": origin}
    )
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "forbidden"
    assert harness.store.list_scans() == []
    deleted = await harness.client.delete(
        "/api/v1/scans/20261208-000000-abcdef", headers={"Origin": origin}
    )
    assert deleted.status_code == 403


@pytest.mark.parametrize(
    "origin",
    ["http://127.0.0.1:8484", "http://127.0.0.1:8484/", "HTTP://127.0.0.1:8484"],
)
async def test_same_origin_writes_are_allowed(harness: Harness, origin: str) -> None:
    response = await harness.client.post(
        "/api/v1/scans", json=SCAN_BODY, headers={"Origin": origin}
    )
    assert response.status_code == 202, response.text


async def test_same_origin_on_the_default_port(make_harness: HarnessFactory) -> None:
    harness = await make_harness(base_url="http://localhost")
    response = await harness.client.post(
        "/api/v1/scans", json=SCAN_BODY, headers={"Origin": "http://localhost"}
    )
    assert response.status_code == 202, response.text


async def test_cross_site_reads_get_no_cors_headers(harness: Harness) -> None:
    response = await harness.client.get(
        "/api/v1/scans", headers={"Origin": "http://evil.example"}
    )
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


async def test_dev_mode_allows_the_vite_origin(
    make_harness: HarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CHAOS_KITTEN_DEV", "1")
    harness = await make_harness()
    preflight = await harness.client.options(
        "/api/v1/scans",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,authorization",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "access-control-allow-credentials" not in preflight.headers
    created = await harness.client.post(
        "/api/v1/scans", json=SCAN_BODY, headers={"Origin": "http://localhost:5173"}
    )
    assert created.status_code == 202
    assert created.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "location" in created.headers["access-control-expose-headers"].lower()


async def test_no_cors_by_default(harness: Harness) -> None:
    preflight = await harness.client.options(
        "/api/v1/scans",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in preflight.headers


# --------------------------------------------------------------- body size


async def test_large_bodies_are_refused(make_harness: HarnessFactory) -> None:
    harness = await make_harness(max_body_bytes=2048)
    body = {"target": TARGET, "spec_content": "x" * 4096}
    response = await harness.client.post("/api/v1/scans", json=body)
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "payload_too_large"


async def test_large_chunked_bodies_are_refused(make_harness: HarnessFactory) -> None:
    harness = await make_harness(max_body_bytes=2048)

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(10):
            yield b"x" * 512

    response = await harness.client.post(
        "/api/v1/scans", content=chunks(), headers={"content-type": "application/json"}
    )
    assert response.status_code == 413


async def test_small_chunked_bodies_are_replayed(make_harness: HarnessFactory) -> None:
    harness = await make_harness()
    payload = (
        b'{"target": "http://api.test", "spec_content": '
        + json.dumps(SPEC_TEXT).encode()
        + b"}"
    )

    async def chunks() -> AsyncIterator[bytes]:
        for start in range(0, len(payload), 100):
            yield payload[start : start + 100]

    response = await harness.client.post(
        "/api/v1/scans", content=chunks(), headers={"content-type": "application/json"}
    )
    assert response.status_code == 202, response.text


async def test_invalid_content_length_is_400(harness: Harness) -> None:
    response = await asgi_request(
        harness.app,
        "POST",
        b"/api/v1/scans",
        headers=[(b"host", b"127.0.0.1:8484"), (b"content-length", b"abc")],
    )
    assert response.status == 400


async def test_anonymous_clients_are_refused_before_the_body_is_read(
    make_harness: HarnessFactory,
) -> None:
    harness = await make_harness(token=TOKEN, max_body_bytes=2048)
    response = await asgi_request(
        harness.app,
        "POST",
        b"/api/v1/scans",
        headers=[(b"host", b"127.0.0.1:8484")],
        body_chunks=[b"x" * 1024] * 10,
    )
    assert response.status == 401


# ------------------------------------------------------- headers and errors


async def test_security_headers_on_every_kind_of_response(harness: Harness) -> None:
    for path in (
        "/api/v1/health",
        "/api/v1/scans",
        "/api/v1/nope",
        "/api/v1/scans/nope",
        "/",
        "/scans/whatever",
        "/assets/index-abc123.js",
        "/assets/missing.js",
    ):
        response = await harness.client.get(path)
        assert_security_headers(response.headers)
    api = await harness.client.get("/api/v1/scans")
    assert api.headers["cache-control"] == "no-store"


async def test_unknown_api_routes_are_json_404(harness: Harness) -> None:
    for method in ("GET", "POST", "DELETE"):
        response = await harness.client.request(method, "/api/v1/does-not-exist")
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/json")
        assert response.json()["error"]["code"] == "not_found"
    response = await harness.client.get("/api")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


async def test_wrong_method_on_a_known_route_is_405(harness: Harness) -> None:
    response = await harness.client.put("/api/v1/scans", json={})
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


async def test_unhandled_errors_are_masked(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(harness.store, "list_scans", explode)
    response = await harness.client.get("/api/v1/scans")
    assert response.status_code == 500
    body = response.json()
    assert body["error"]["code"] == "internal"
    assert "secret internal detail" not in response.text
    assert_security_headers(response.headers)


async def test_openapi_is_served_but_no_swagger_ui(harness: Harness) -> None:
    schema = (await harness.client.get("/api/v1/openapi.json")).json()
    assert "/api/v1/scans" in schema["paths"]
    docs = await harness.client.get("/docs")
    assert "swagger" not in docs.text.lower()  # SPA fallback, not Swagger UI
