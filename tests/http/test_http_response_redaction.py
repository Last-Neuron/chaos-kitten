"""Responses, redirects and audit entries never keep the scan's own secrets."""

from __future__ import annotations

import json
import time

import httpx
import pytest

from chaos_kitten.http.audit import MemoryAuditSink
from chaos_kitten.http.redaction import (
    REDACTED,
    Redactor,
    config_credential_params,
    config_secrets,
    is_sensitive_header,
)
from chaos_kitten.models.http import RequestSpec, ResponseRecord

from .conftest import MockServer, executor_for, make_config

KEY = "ck-test-query-key-not-real-0001"
TOKEN = "ck-test-bearer-token-not-real-0002"
TARGET_HEADER_SECRET = "ck-test-gateway-key-not-real-0003"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example key id


# --------------------------------------------------------------- header names


@pytest.mark.parametrize(
    "name",
    [
        "Ocp-Apim-Subscription-Key",
        "x-functions-key",
        "X-Vault-Token",
        "X-RapidAPI-Key",
        "X-Client-Secret",
        "X-Signature",
        "X-Hub-Signature-256",
        "X-Custom-Key",
        "X-Amz-Security-Token",
        "Private-Token",
    ],
)
def test_vendor_credential_headers_are_sensitive(name: str) -> None:
    assert is_sensitive_header(name)


@pytest.mark.parametrize(
    "name",
    [
        "WWW-Authenticate",
        "Proxy-Authenticate",
        "Authentication-Info",
        "Access-Control-Allow-Headers",
        "Access-Control-Expose-Headers",
        "Idempotency-Key",
        "Sec-WebSocket-Key",
        "Author",
        "Content-Type",
        "X-Request-Id",
        "Cache-Control",
    ],
)
def test_ordinary_headers_are_not_sensitive(name: str) -> None:
    assert not is_sensitive_header(name)


def test_vendor_header_in_target_headers_is_a_config_secret() -> None:
    config = make_config(
        target={"headers": {"Ocp-Apim-Subscription-Key": TARGET_HEADER_SECRET}}
    )
    assert TARGET_HEADER_SECRET in config_secrets(config)
    config = make_config(target={"headers": {"Accept-Language": "en-GB,en;q=0.9"}})
    assert "en-GB,en;q=0.9" not in config_secrets(config)


def test_target_cookie_values_are_config_secrets() -> None:
    config = make_config(target={"headers": {"Cookie": f"lang=en; session={TOKEN}"}})
    assert TOKEN in config_secrets(config)


def test_query_api_key_name_is_a_credential_param() -> None:
    config = make_config(
        auth={
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "sig",
                    "value": KEY,
                    "location": "query",
                }
            }
        }
    )
    assert config_credential_params(config) == ["sig"]
    assert Redactor.from_config(config).is_credential_param("SIG")


# ---------------------------------------------------------------- Redactor


def response(**kw: object) -> ResponseRecord:
    return ResponseRecord(status=200, **kw)  # type: ignore[arg-type]


def test_redact_response_masks_secret_everywhere() -> None:
    r = Redactor([KEY, TOKEN], credential_params=["sig"])
    record = response(
        headers=[
            ("Location", f"/next?sig=abc123&page=2&access_token={TOKEN}"),
            ("Link", f"</p2?api_key={KEY}>; rel=next"),
            ("X-Echo", f"Bearer {TOKEN}"),
            ("Content-Type", "application/json"),
        ],
        body=json.dumps({"you_sent": KEY, "auth": f"Bearer {TOKEN}"}),
        final_url="http://api.test/next?sig=abc123&page=2",
        redirect_chain=[f"http://api.test/items?api_key={KEY}&x=1"],
    )
    out = r.redact_response(record)
    dumped = out.model_dump_json()
    assert KEY not in dumped and TOKEN not in dumped and "abc123" not in dumped
    assert ("Content-Type", "application/json") in out.headers
    assert out.final_url == f"http://api.test/next?sig={REDACTED}&page=2"
    assert out.redirect_chain == [f"http://api.test/items?api_key={REDACTED}&x=1"]
    assert out.headers[0] == (
        "Location",
        f"/next?sig={REDACTED}&page=2&access_token={REDACTED}",
    )


def test_redact_response_keeps_oracle_data() -> None:
    """Secret *shapes* served by the target are findings, not our credentials."""
    r = Redactor([KEY])
    body = f'{{"aws": "{AWS_EXAMPLE}", "err": "\' OR 1=1--", "jwt": "eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJlMTIz"}}'
    record = response(body=body, final_url="http://api.test/a?q=%27&page=1")
    assert r.redact_response(record) is record  # nothing to change


def test_short_secret_not_substring_redacted_in_responses() -> None:
    r = Redactor(["abc"])
    record = response(body="abcdef abc", headers=[("X-Id", "abc")])
    out = r.redact_response(record)
    assert out.body == "abcdef abc"  # substrings of short secrets kept
    assert out.headers == [("X-Id", REDACTED)]  # exact whole value masked


def test_redact_url_only_touches_credential_params() -> None:
    r = Redactor()
    assert (
        r.redact_url("http://h/p?q=1&token=t0k3n#frag")
        == f"http://h/p?q=1&token={REDACTED}#frag"
    )
    assert (
        r.redact_url("http://h/p?tokenizer=1&secretary=x")
        == "http://h/p?tokenizer=1&secretary=x"
    )
    assert r.redact_url("http://h/p?password=") == "http://h/p?password="
    assert r.redact_url("http://h/a%3Fb") == "http://h/a%3Fb"


HOSTILE = [
    "?" * (2 << 20),
    "?" + "a" * (2 << 20),
    "&a" * (1 << 20),
    "?" + ("a" * 255 + "&") * 8000,
    "-----BEGIN RSA PRIVATE KEY-----" + "-" * (2 << 20),
    "-----BEGIN PRIVATE KEY-----" + "----x" * 400_000,
    "eyJ" * 700_000,
    "AKIA" * 500_000,
]


@pytest.mark.parametrize("text", HOSTILE, ids=range(len(HOSTILE)))
def test_redaction_is_fast_on_hostile_input(text: str) -> None:
    r = Redactor([KEY, TOKEN, "abc"], credential_params=["sig"])
    start = time.perf_counter()
    r.redact_url(text)
    r.redact_known(text)
    r.redact_text(text)
    r.redact_response(
        response(body=text, headers=[("Location", text[:4096])], final_url=text)
    )
    assert time.perf_counter() - start < 2.0


def test_private_key_still_redacted_in_requests() -> None:
    pem = "-----BEGIN EC PRIVATE KEY-----\nAAAA-BBBB\n-----END EC PRIVATE KEY-----"
    assert Redactor().redact_text(f"x {pem} y") == f"x {REDACTED} y"


# ---------------------------------------------------------- executor level


def echo_server() -> MockServer:
    """Echoes credentials back in the body and redirect URLs (as many APIs do)."""

    def handler(request: httpx.Request) -> httpx.Response:
        query = request.url.query.decode()
        if request.url.path == "/items":
            return httpx.Response(301, headers={"location": f"/items/?{query}"})
        if request.url.path == "/items/":
            return httpx.Response(302, headers={"location": "/items/page1"})
        return httpx.Response(
            200,
            headers={"x-echo-auth": request.headers.get("authorization", "")},
            json={"query": query, "auth": request.headers.get("authorization")},
        )

    return MockServer(handler)


async def test_reflected_query_key_never_stored() -> None:
    server, audit = echo_server(), MemoryAuditSink()
    config = make_config(
        executor={"follow_redirects": True},
        auth={
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "api_key",
                    "value": KEY,
                    "location": "query",
                }
            }
        },
    )
    async with executor_for(server, config, audit=audit) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/items"))
        reflected = await http.send(RequestSpec(method="GET", path="/items/page1"))
    assert exchange.response is not None and exchange.response.status == 200
    stored = exchange.model_dump_json() + reflected.model_dump_json()
    stored += "".join(e.model_dump_json() for e in audit.entries)
    assert KEY not in stored
    assert audit.entries[0].redirects == [
        "http://api.test/items",
        "http://api.test/items/",
    ]
    # the key is attached once per hop, never duplicated by a carried-over query
    for seen in server.seen:
        assert [v for k, v in seen.query if k == "api_key"] == [KEY]


async def test_reflected_bearer_token_never_stored() -> None:
    server = echo_server()
    config = make_config(
        auth={"identities": {"default": {"type": "bearer", "token": TOKEN}}}
    )
    async with executor_for(server, config) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/me"))
    assert server.last.headers["authorization"] == f"Bearer {TOKEN}"  # still sent
    assert exchange.response is not None
    assert TOKEN not in exchange.model_dump_json()
    assert exchange.response.header("x-echo-auth") == f"Bearer {REDACTED}"


async def test_cross_origin_hop_does_not_carry_query_key() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "api.test":
            return httpx.Response(
                302,
                headers={"location": f"http://cdn.test/f?{request.url.query.decode()}"},
            )
        return httpx.Response(200, text="file")

    server = MockServer(handler)
    config = make_config(
        executor={"follow_redirects": True},
        safety={"allowed_domains": ["api.test", "cdn.test"]},
        auth={
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "api_key",
                    "value": KEY,
                    "location": "query",
                }
            }
        },
    )
    async with executor_for(server, config) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/download"))
    assert [s.url.split("?")[0] for s in server.seen] == [
        "http://api.test/download",
        "http://cdn.test/f",
    ]
    assert KEY not in server.seen[1].url
    assert KEY not in exchange.model_dump_json()


async def test_aws_shaped_key_in_body_is_kept_for_detection() -> None:
    server = MockServer(
        lambda r: httpx.Response(200, text=f"aws_access_key_id={AWS_EXAMPLE}")
    )
    async with executor_for(server, make_config()) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/config"))
    assert exchange.response is not None and AWS_EXAMPLE in exchange.response.body
