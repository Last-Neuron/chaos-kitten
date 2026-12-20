"""Credentials in URL userinfo: used for the requests that need them, never shown.

The placeholder passwords below are not real secrets.
"""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from pydantic import ValidationError

from chaos_kitten.config.loader import format_validation_error
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.store import redact_config
from chaos_kitten.http.redaction import REDACTED, Redactor, config_secrets
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.url_credentials import (
    basic_authorization,
    mask_url_credentials,
    strip_url_credentials,
    url_credentials,
    url_secrets,
)

from .conftest import MockServer, executor_for, make_config

PASSWORD = "PLACEHOLDER-TARGET-PASS"
SPEC_PASSWORD = "PLACEHOLDER-SPEC-PASS"
TARGET_WITH_CREDS = f"http://alice:{PASSWORD}@api.test"
SPEC_WITH_CREDS = f"http://bob:{SPEC_PASSWORD}@specs.test/openapi.json"


def basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


# ------------------------------------------------------------------ helpers


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        ("http://alice:s3cret@api.test/v1", "http://alice:***@api.test/v1"),
        ("https://TOKEN@api.test", "https://***@api.test"),
        # a key as the Basic username, with an empty, placeholder or short
        # password: the username is the secret, the whole userinfo is masked
        ("https://alice:@api.test", "https://***@api.test"),
        ("https://sk_test_PLACEHOLDER:@api.test/spec", "https://***@api.test/spec"),
        ("https://PLACEHOLDER-KEY:X@api.test", "https://***@api.test"),
        ("http://alice:abc@api.test", "http://***@api.test"),
        ("http://alice:%41%42%43@api.test", "http://***@api.test"),
        ("http://alice:abcd@api.test", "http://alice:***@api.test"),
        ("http://:PLACEHOLDER-PASS@api.test", "http://***@api.test"),
        # a raw '@' in the password: masked up to the last '@' of the authority
        ("http://alice:p@ss@api.test/x?y=1", "http://alice:***@api.test/x?y=1"),
        (
            "could not fetch http://a:PASS-1@x.test/spec (via https://c:PASS-2@y.test)",
            "could not fetch http://a:***@x.test/spec (via https://c:***@y.test)",
        ),
        ("mailto:alice@example.com", "mailto:alice@example.com"),
        ("http://api.test/users/@me", "http://api.test/users/@me"),
        ("http://api.test/?next=a@b", "http://api.test/?next=a@b"),
        ("plain text", "plain text"),
    ],
)
def test_mask_url_credentials(text: str, masked: str) -> None:
    assert mask_url_credentials(text) == masked
    assert mask_url_credentials(masked) == masked  # idempotent


def test_credentials_are_decoded_and_stripped() -> None:
    url = "https://al%40ice:p%3Ass%2Fword@api.test:8443/v1?x=1"
    assert url_credentials(url) == ("al@ice", "p:ss/word")
    assert strip_url_credentials(url) == "https://api.test:8443/v1?x=1"
    assert url_credentials("https://TOKEN@api.test") == ("TOKEN", None)
    assert url_credentials("https://api.test") is None
    assert basic_authorization(url) == basic("al@ice", "p:ss/word")
    secrets = url_secrets(url)
    assert "p:ss/word" in secrets and "p%3Ass%2Fword" in secrets
    assert basic("al@ice", "p:ss/word").split()[1] in secrets
    assert "al@ice" not in secrets  # a real password: the username is no secret


@pytest.mark.parametrize(
    "userinfo",
    ["PLACEHOLDER-KEY", "PLACEHOLDER-KEY:", "PLACEHOLDER-KEY:X", "PLACEHOLDER-KEY:abc"],
)
def test_a_key_given_as_the_username_is_a_secret(userinfo: str) -> None:
    """``curl -u KEY:`` style: the username is the key (no or a dummy password)."""
    url = f"https://{userinfo}@api.test"
    assert "PLACEHOLDER-KEY" in url_secrets(url)
    assert "PLACEHOLDER-KEY" not in mask_url_credentials(url)
    config = make_config(target={"base_url": url})
    assert "PLACEHOLDER-KEY" in config_secrets(config)
    cleaned = Redactor.from_config(config).redact_known("echo PLACEHOLDER-KEY")
    assert "PLACEHOLDER-KEY" not in cleaned


# ------------------------------------------------------------------- config


def test_config_moves_url_credentials_out_of_the_urls() -> None:
    config = ChaosKittenConfig.model_validate(
        {
            "target": {
                "base_url": TARGET_WITH_CREDS + "/v1",
                "spec": SPEC_WITH_CREDS,
                "mcp_endpoints": [
                    "/mcp",
                    f"http://carol:{PASSWORD}-MCP@api.test/agent",
                ],
            },
            "llm": {"provider": "none"},
        }
    )
    assert config.target.base_url == "http://api.test/v1"
    assert config.target.spec == "http://specs.test/openapi.json"
    assert config.target.mcp_endpoints == ["/mcp", "http://api.test/agent"]
    assert config.target.url_credentials == [
        ("http://api.test/v1", "alice", PASSWORD),
        ("http://specs.test/openapi.json", "bob", SPEC_PASSWORD),
        ("http://api.test/agent", "carol", f"{PASSWORD}-MCP"),
    ]
    # Nothing that is dumped (config.json, the server's settings) holds them.
    for dumped in (
        config.model_dump_json(),
        json.dumps(redact_config(config)),
        repr(config),
    ):
        assert PASSWORD not in dumped and SPEC_PASSWORD not in dumped
    # A copy keeps them (the server and MCP targets copy the config).
    assert config.model_copy(deep=True).target.url_credentials


def test_redact_config_masks_credentials_in_any_url() -> None:
    config = make_config(
        target={
            "headers": {"X-Upstream": TARGET_WITH_CREDS, "X-Docs": SPEC_WITH_CREDS}
        },
    )
    dumped = json.dumps(redact_config(config))
    assert PASSWORD not in dumped and SPEC_PASSWORD not in dumped
    assert "http://alice:***@api.test" in dumped


def test_invalid_base_url_message_masks_credentials() -> None:
    with pytest.raises(ValidationError) as caught:
        ChaosKittenConfig.model_validate(
            {"target": {"base_url": f"ftp://alice:{PASSWORD}@api.test"}}
        )
    # What the CLI and the server show (they drop pydantic's ``input``).
    assert PASSWORD not in format_validation_error(caught.value)
    assert "ftp://alice:***@api.test" in format_validation_error(caught.value)


def test_scan_result_masks_target_and_spec_source() -> None:
    result = ScanResult(
        id="20260101-000000-abcdef",
        status=ScanStatus.FAILED,
        target=TARGET_WITH_CREDS,
        spec_source=SPEC_WITH_CREDS,
        errors=[f"could not fetch {SPEC_WITH_CREDS}: HTTP 500"],
    )
    dumped = result.model_dump_json()
    assert PASSWORD not in dumped and SPEC_PASSWORD not in dumped
    assert result.target == "http://alice:***@api.test"
    assert result.spec_source == "http://bob:***@specs.test/openapi.json"


# --------------------------------------------------------------- redaction


def test_redactor_scrubs_the_password_and_basic_token() -> None:
    config = make_config(target={"base_url": TARGET_WITH_CREDS})
    secrets = config_secrets(config)
    assert PASSWORD in secrets
    assert basic("alice", PASSWORD).split()[1] in secrets
    redactor = Redactor.from_config(config)
    body = f"you sent {basic('alice', PASSWORD)} with password={PASSWORD}"
    cleaned = redactor.redact_known(body)
    assert PASSWORD not in cleaned
    assert basic("alice", PASSWORD).split()[1] not in cleaned
    assert REDACTED in cleaned


# ---------------------------------------------------------------- executor


async def test_executor_sends_url_credentials_to_their_origin_only() -> None:
    def reflect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, text=f"auth={request.headers.get('authorization', '-')}"
        )

    server = MockServer(reflect)
    config = make_config(
        target={"base_url": TARGET_WITH_CREDS},
        auth={"identities": {"user_b": {"type": "bearer", "token": "bob-not-real"}}},
        safety={"allowed_domains": ["api.test", "other.test"]},
    )
    seen: dict[str, str | None] = {}
    async with executor_for(server, config) as http:
        for label, spec in {
            "default": RequestSpec(method="GET", path="/me"),
            "anonymous": RequestSpec(method="GET", path="/me", identity=None),
            "user_b": RequestSpec(method="GET", path="/me", identity="user_b"),
            "other-origin": RequestSpec(method="GET", path="http://other.test/me"),
        }.items():
            exchange = await http.send(spec)
            seen[label] = server.last.headers.get("authorization")
            recorded = exchange.model_dump_json()
            assert PASSWORD not in recorded
            assert basic("alice", PASSWORD).split()[1] not in recorded, label
            assert "api.test" in recorded or "other.test" in recorded
            assert "alice:" not in recorded
    assert seen == {
        "default": basic("alice", PASSWORD),
        "anonymous": None,
        "user_b": "Bearer bob-not-real",
        "other-origin": None,
    }
    assert all("alice" not in s.url and PASSWORD not in s.url for s in server.seen)


async def test_explicit_authorization_wins_over_url_credentials() -> None:
    server = MockServer()
    config = make_config(
        target={
            "base_url": TARGET_WITH_CREDS,
            "headers": {"Authorization": "Bearer configured-not-real"},
        }
    )
    async with executor_for(server, config) as http:
        await http.send(RequestSpec(method="GET", path="/me"))
    assert server.last.headers["authorization"] == "Bearer configured-not-real"


async def test_spec_fetch_uses_the_spec_url_credentials() -> None:
    server = MockServer(lambda request: httpx.Response(200, text="openapi: 3.0.3"))
    config = make_config(
        target={"base_url": TARGET_WITH_CREDS, "spec": SPEC_WITH_CREDS},
        safety={"allowed_domains": ["api.test", "specs.test"]},
    )
    async with executor_for(server, config) as http:
        assert config.target.spec is not None
        assert await http.fetch_text(config.target.spec) == "openapi: 3.0.3"
        assert server.last.headers["authorization"] == basic("bob", SPEC_PASSWORD)
        assert server.last.url == "http://specs.test/openapi.json"
        await http.fetch_text("http://api.test/openapi.json")
        assert server.last.headers["authorization"] == basic("alice", PASSWORD)


async def test_spec_fetch_lets_an_explicit_authorization_win() -> None:
    """URL credentials are only a fallback, for spec downloads as for scan
    requests: an ``Authorization`` in ``target.headers`` wins."""
    server = MockServer(lambda request: httpx.Response(200, text="openapi: 3.0.3"))
    config = make_config(
        target={
            "base_url": TARGET_WITH_CREDS,
            "spec": f"http://bob:{SPEC_PASSWORD}@api.test/openapi.json",
            "headers": {"Authorization": "Bearer configured-not-real"},
        }
    )
    async with executor_for(server, config) as http:
        await http.send(RequestSpec(method="GET", path="/me"))
        assert server.last.headers["authorization"] == "Bearer configured-not-real"
        assert config.target.spec is not None
        await http.fetch_text(config.target.spec)
        assert server.last.headers["authorization"] == "Bearer configured-not-real"
        await http.fetch_text("http://api.test/other.json")
        assert server.last.headers["authorization"] == "Bearer configured-not-real"


async def test_spec_fetch_lets_the_default_identity_win() -> None:
    server = MockServer(lambda request: httpx.Response(200, text="openapi: 3.0.3"))
    config = make_config(
        target={"base_url": TARGET_WITH_CREDS},
        auth={
            "identities": {"default": {"type": "bearer", "token": "identity-not-real"}}
        },
    )
    async with executor_for(server, config) as http:
        await http.send(RequestSpec(method="GET", path="/me"))
        assert server.last.headers["authorization"] == "Bearer identity-not-real"
        await http.fetch_text("http://api.test/openapi.json")
        assert server.last.headers["authorization"] == "Bearer identity-not-real"


async def test_spec_fetch_on_another_origin_keeps_its_own_credentials() -> None:
    """The target's ``Authorization`` never goes to another origin, so a spec
    there is fetched with its own URL credentials; a redirect to a third
    origin carries none."""

    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"location": "/openapi.json"})
        if request.url.path == "/away":
            return httpx.Response(
                302, headers={"location": "http://cdn.test/openapi.json"}
            )
        return httpx.Response(200, text="openapi: 3.0.3")

    server = MockServer(serve)
    config = make_config(
        target={
            "base_url": TARGET_WITH_CREDS,
            "headers": {"Authorization": "Bearer configured-not-real"},
        },
        safety={"allowed_domains": ["api.test", "specs.test", "cdn.test"]},
    )
    bob = basic("bob", SPEC_PASSWORD)
    async with executor_for(server, config) as http:
        await http.fetch_text(f"http://bob:{SPEC_PASSWORD}@specs.test/moved")
        assert [(s.url, s.headers.get("authorization")) for s in server.seen] == [
            ("http://specs.test/moved", bob),
            ("http://specs.test/openapi.json", bob),  # same origin: kept
        ]
        server.seen.clear()
        await http.fetch_text(f"http://bob:{SPEC_PASSWORD}@specs.test/away")
        assert [(s.url, s.headers.get("authorization")) for s in server.seen] == [
            ("http://specs.test/away", bob),
            ("http://cdn.test/openapi.json", None),  # never across origins
        ]


async def test_spec_url_credentials_win_on_the_target_origin() -> None:
    server = MockServer(lambda request: httpx.Response(200, text="openapi: 3.0.3"))
    config = make_config(
        target={
            "base_url": TARGET_WITH_CREDS,
            "spec": f"http://bob:{SPEC_PASSWORD}@api.test/openapi.json",
        }
    )
    async with executor_for(server, config) as http:
        assert config.target.spec == "http://api.test/openapi.json"
        await http.fetch_text(config.target.spec)
        assert server.last.headers["authorization"] == basic("bob", SPEC_PASSWORD)
        await http.send(RequestSpec(method="GET", path="/me"))
        assert server.last.headers["authorization"] == basic("alice", PASSWORD)
