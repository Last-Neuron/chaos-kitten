"""Login and token requests obey the safety policy; overrides are re-checked as sent.

Regression tests for two review findings:

* ``_auth_send`` checked scope, rate and budget but not the safety policy, so
  a login identity could send ``DELETE``/``PURGE``, hit ``exclude_paths`` or
  call an MCP tool that is not read-only, in safe mode.
* The safety check ran on the bare request, before ``target.headers`` and the
  identity's credentials were added, so a credential named
  ``X-HTTP-Method-Override`` (or ``_method`` in the query) with the value
  ``DELETE`` turned requests into deletes in safe mode.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from chaos_kitten.exceptions import AuthError
from chaos_kitten.http import HttpExecutor, MemoryAuditSink
from chaos_kitten.models.http import ErrorKind, RequestSpec

from .conftest import MockServer, executor_for, make_config


def token_server() -> MockServer:
    """Answers every request with a login token."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": "tok-test", "access_token": "a"})

    return MockServer(handler)


def login_config(login: dict[str, Any], **sections: Any) -> Any:
    return make_config(
        auth={"identities": {"default": {"type": "login", "login": login}}},
        **sections,
    )


# ------------------------------------------------------------ login requests

REFUSED_LOGINS: dict[str, tuple[dict[str, Any], str]] = {
    "delete": ({"method": "DELETE", "path": "/admin/users/1"}, "DELETE is blocked"),
    "purge": ({"method": "PURGE", "path": "/admin/cache"}, "PURGE is blocked"),
    "override-in-body": (
        {"path": "/login", "body": {"_method": "DELETE"}},
        "method override to DELETE",
    ),
    "override-in-query": (
        {"path": "/login?_method=DELETE"},
        "method override to DELETE",
    ),
    "mcp-tools-call": (
        {
            "path": "/mcp",
            "body": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "wipe_database", "arguments": {}},
            },
        },
        "mcp tool may change state",
    ),
}


@pytest.mark.parametrize("case", sorted(REFUSED_LOGINS))
async def test_unsafe_login_request_is_refused_and_never_sent(case: str) -> None:
    login, reason = REFUSED_LOGINS[case]
    server = token_server()
    audit = MemoryAuditSink()
    http = executor_for(server, login_config(login), audit=audit)
    with pytest.raises(AuthError, match="refused by the safety policy") as info:
        await http.__aenter__()
    assert reason in str(info.value)
    assert server.seen == []
    assert http.stats.sent == 0
    entry = audit.entries[-1]
    assert entry.kind == "auth"
    assert entry.error_kind == ErrorKind.SAFETY_BLOCKED.value
    assert entry.status is None


async def test_login_to_an_excluded_path_is_refused_even_in_destructive_mode() -> None:
    server = token_server()
    config = login_config(
        {"path": "/admin/login"},
        safety={"exclude_paths": ["/admin/*"], "destructive_mode": True},
    )
    with pytest.raises(AuthError, match="exclude pattern"):
        async with executor_for(server, config):
            pass
    assert server.seen == []


async def test_oauth2_token_request_to_an_excluded_path_is_refused() -> None:
    server = token_server()
    config = make_config(
        auth={
            "identities": {
                "default": {
                    "type": "oauth2_client_credentials",
                    "token_url": "/oauth/token",
                    "client_id": "cid",
                    "client_secret": "not-a-real-secret",
                }
            }
        },
        safety={"exclude_paths": ["/oauth/*"]},
    )
    with pytest.raises(AuthError, match="exclude pattern"):
        async with executor_for(server, config):
            pass
    assert server.seen == []


async def test_destructive_mode_allows_a_delete_login() -> None:
    server = token_server()
    config = login_config(
        {"method": "DELETE", "path": "/session"}, safety={"destructive_mode": True}
    )
    async with executor_for(server, config) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/me"))
    assert [(s.method, s.path) for s in server.seen] == [
        ("DELETE", "/session"),
        ("GET", "/me"),
    ]
    assert exchange.error_kind == ErrorKind.NONE


async def test_a_plain_post_login_still_works() -> None:
    server = token_server()
    async with executor_for(server, login_config({"path": "/login"})) as http:
        exchange = await http.send(RequestSpec(method="GET", path="/me"))
    assert exchange.error_kind == ErrorKind.NONE
    assert server.last.headers["authorization"] == "Bearer tok-test"


# ------------------------------------------- overrides in the request as sent


def unsafe(config: Any, server: MockServer, **kwargs: Any) -> HttpExecutor:
    """An executor in safe mode for a config the validator would refuse.

    The config is built in destructive mode (so it validates) and the
    executor is then switched to safe mode: the executor must refuse on its
    own, whatever the config layer let through.
    """
    http = executor_for(server, config, **kwargs)
    http.safety.destructive_mode = False
    return http


OVERRIDE_CONFIGS: dict[str, dict[str, Any]] = {
    "api-key-header": {
        "auth": {
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "X-HTTP-Method-Override",
                    "value": "DELETE",
                }
            }
        }
    },
    "api-key-query": {
        "auth": {
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "_method",
                    "value": "DELETE",
                    "location": "query",
                }
            }
        }
    },
    "api-key-query-encoded": {
        "auth": {
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "%5Fmethod",
                    "value": "purge",
                    "location": "query",
                }
            }
        }
    },
    "target-header": {"target": {"headers": {"X-Method-Override": "DELETE"}}},
}


@pytest.mark.parametrize("case", sorted(OVERRIDE_CONFIGS))
async def test_override_added_by_credentials_is_refused(case: str) -> None:
    server = MockServer()
    config = make_config(safety={"destructive_mode": True}, **OVERRIDE_CONFIGS[case])
    async with unsafe(config, server) as http:
        exchange = await http.send(RequestSpec(method="POST", path="/notes", body=None))
    assert exchange.error_kind == ErrorKind.SAFETY_BLOCKED
    assert "method override to" in (exchange.error or "")
    assert exchange.attempts == 0
    assert server.seen == []
    assert http.stats.blocked == 1


async def test_login_token_in_an_override_header_is_refused() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"token": "DELETE"})

    server = MockServer(handler)
    config = login_config(
        {
            "path": "/login",
            "header_name": "X-HTTP-Method-Override",
            "header_prefix": "",
        },
        safety={"destructive_mode": True},
    )
    async with unsafe(config, server) as http:
        exchange = await http.send(RequestSpec(method="POST", path="/notes"))
    assert exchange.error_kind == ErrorKind.SAFETY_BLOCKED
    assert [s.path for s in server.seen] == ["/login"]


async def test_override_from_credentials_refused_in_dry_run_and_bursts() -> None:
    server = MockServer()
    config = make_config(
        safety={"destructive_mode": True}, **OVERRIDE_CONFIGS["api-key-header"]
    )
    async with unsafe(config, server) as http:
        burst = await http.send_burst(
            [RequestSpec(method="POST", path="/notes") for _ in range(3)]
        )
        http.safety.dry_run = True
        dry = await http.send(RequestSpec(method="POST", path="/notes"))
    assert {e.error_kind for e in burst} == {ErrorKind.SAFETY_BLOCKED}
    assert dry.error_kind == ErrorKind.SAFETY_BLOCKED
    assert server.seen == []


async def test_harmless_override_and_destructive_mode_are_still_sent() -> None:
    server = MockServer()
    patch = make_config(target={"headers": {"X-HTTP-Method-Override": "PATCH"}})
    async with executor_for(server, patch) as http:
        sent = await http.send(RequestSpec(method="POST", path="/notes"))
    assert sent.error_kind == ErrorKind.NONE
    destructive = make_config(
        safety={"destructive_mode": True}, **OVERRIDE_CONFIGS["api-key-query"]
    )
    async with executor_for(server, destructive) as http:
        allowed = await http.send(RequestSpec(method="POST", path="/notes"))
    assert allowed.error_kind == ErrorKind.NONE
    assert server.last.query == [("_method", "DELETE")]


async def test_override_credential_stripped_on_requests_without_identity() -> None:
    """``identity=None`` sends no credentials, so there is nothing to refuse."""
    server = MockServer()
    config = make_config(
        safety={"destructive_mode": True}, **OVERRIDE_CONFIGS["api-key-header"]
    )
    async with unsafe(config, server) as http:
        exchange = await http.send(
            RequestSpec(method="POST", path="/notes", identity=None)
        )
    assert exchange.error_kind == ErrorKind.NONE
    assert "x-http-method-override" not in server.last.headers


async def test_redirect_that_adds_an_override_is_not_followed() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/notes" and not request.url.query:
            return httpx.Response(307, headers={"location": "/notes?_method=DELETE"})
        return httpx.Response(200, text="deleted")

    server = MockServer(handler)
    async with executor_for(server) as http:
        exchange = await http.send(
            RequestSpec(method="POST", path="/notes", follow_redirects=True)
        )
    assert exchange.error_kind == ErrorKind.SAFETY_BLOCKED
    assert "redirect to" in (exchange.error or "")
    assert [s.target for s in server.seen] == ["/notes"]
