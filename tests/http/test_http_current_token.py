"""``HttpExecutor.current_token``: the live header token of an identity.

The engine passes it as ``CheckContext.credential_lookup`` so token-based
checks (JWT) also see tokens obtained at runtime by login / OAuth2 identities.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from chaos_kitten.http import HttpExecutor

from .conftest import FakeClock, MockServer, executor_for, make_config

LOGIN_TOKEN = "login-tok-not-real-1"


def _identities(**identities: dict[str, Any]) -> dict[str, Any]:
    return {"identities": identities}


@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        ({"type": "bearer", "token": " static-tok "}, "static-tok"),
        ({"type": "api_key", "name": "X-Api-Key", "value": "key-1"}, "key-1"),
        ({"type": "api_key", "name": "k", "value": "key-1", "location": "query"}, None),
        (
            {"type": "api_key", "name": "k", "value": "key-1", "location": "cookie"},
            None,
        ),
        ({"type": "basic", "username": "u", "password": "p"}, None),
        ({"type": "cookie", "cookies": {"sid": "c-1"}}, None),
        ({"type": "none"}, None),
    ],
)
async def test_static_identities(
    identity: dict[str, Any], expected: str | None
) -> None:
    config = make_config(auth=_identities(default=identity))
    async with executor_for(MockServer(), config) as http:
        assert await http.current_token("default") == expected
        assert await http.current_token("nobody") is None


async def test_login_identity_token_after_bootstrap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(
                200, json={"data": {"token": f"Bearer {LOGIN_TOKEN}"}}
            )
        return httpx.Response(200, text="ok")

    login = {"path": "/login", "token_path": "data.token", "header_name": "X-Auth"}
    config = make_config(auth=_identities(default={"type": "login", "login": login}))
    server = MockServer(handler)
    http = executor_for(server, config)
    assert await http.current_token("default") is None  # not logged in yet
    async with http:
        assert await http.current_token("default") == LOGIN_TOKEN  # bare token
    # closed: the last known token, without any network request
    sent = len(server.seen)
    assert await http.current_token("default") == LOGIN_TOKEN
    assert len(server.seen) == sent


async def test_login_with_session_cookies_only_has_no_token() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200, json={}, headers={"set-cookie": "sid=s-not-real; Path=/"}
        )

    login = {"path": "/login", "token_path": "missing"}
    config = make_config(auth=_identities(default={"type": "login", "login": login}))
    async with executor_for(MockServer(handler), config) as http:
        assert await http.current_token("default") is None


async def test_oauth2_token_is_refreshed_when_expired() -> None:
    issued: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/token":
            issued.append(f"oauth-tok-not-real-{len(issued) + 1}")
            return httpx.Response(
                200, json={"access_token": issued[-1], "expires_in": 60}
            )
        return httpx.Response(200, text="ok")

    identity = {
        "type": "oauth2_client_credentials",
        "token_url": "/token",
        "client_id": "cid",
        "client_secret": "csecret-not-real",
    }
    clock = FakeClock()
    config = make_config(auth=_identities(default=identity))
    async with executor_for(MockServer(handler), config, clock=clock) as http:
        assert await http.current_token("default") == "oauth-tok-not-real-1"
        clock.now += 3600  # expired: reading the token refreshes it first
        assert await http.current_token("default") == "oauth-tok-not-real-2"


async def test_failed_refresh_answers_none_instead_of_raising() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.url.path == "/token":
            calls += 1
            if calls == 1:
                return httpx.Response(
                    200, json={"access_token": "oauth-tok-not-real", "expires_in": 60}
                )
            return httpx.Response(500, json={"error": "down"})
        return httpx.Response(200, text="ok")

    identity = {
        "type": "oauth2_client_credentials",
        "token_url": "/token",
        "client_id": "cid",
        "client_secret": "csecret-not-real",
    }
    clock = FakeClock()
    config = make_config(auth=_identities(default=identity))
    http: HttpExecutor = executor_for(MockServer(handler), config, clock=clock)
    async with http:
        clock.now += 3600
        assert await http.current_token("default") is None
