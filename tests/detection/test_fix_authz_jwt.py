"""Regression tests for the JWT check (review findings #9, #15).

* #9  — the token is taken from ``CheckContext.identity_token``: a live
  login/OAuth2 token through ``credential_lookup`` (wired by the engine), or a
  static bearer / header API key. Forged tokens are sent in the identity's own
  header and prefix.
* #15 — ``jwt.weak_secret`` is a property of the token: one host-wide finding
  (same id for every endpoint), with the cracked secret redacted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
import pytest
from conftest import FakeTarget, json_response, make_config, make_endpoint, profile

from chaos_kitten.detection.active.jwt import JwtCheck, jwt_claims
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import ApiSurface, Endpoint


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def make_jwt(secret: str, alg: str = "HS256", sub: str = "alice") -> str:
    digest = {
        "HS256": hashlib.sha256,
        "HS384": hashlib.sha384,
        "HS512": hashlib.sha512,
    }[alg]
    head = _b64(json.dumps({"alg": alg, "typ": "JWT"}).encode())
    body = _b64(json.dumps({"sub": sub, "role": "user"}).encode())
    sig = _b64(hmac.new(secret.encode(), f"{head}.{body}".encode(), digest).digest())
    return f"{head}.{body}.{sig}"


WEAK = make_jwt("changeme")
LOGIN_AUTH = {
    "identities": {
        "default": {
            "type": "login",
            "login": {
                "path": "/auth/login",
                "body": {"username": "alice", "password": "pw"},
                "token_path": "access_token",
                "header_name": "X-Auth",
                "header_prefix": "Token ",
            },
        }
    }
}


def _alg(token: str) -> str | None:
    try:
        head = token.split(".")[0]
        return str(
            json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))["alg"]
        )
    except Exception:  # noqa: BLE001
        return None


class _Api:
    """Accepts the real token and (vulnerable) any alg=none token, in ``header``."""

    def __init__(self, header: str, prefix: str, token: str = WEAK) -> None:
        self.header, self.prefix, self.token = header, prefix, token
        self.seen: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if request.url.path == "/auth/login":
            return json_response({"access_token": self.token})
        raw = request.headers.get(self.header, "")
        if not raw.startswith(self.prefix):
            return json_response({"error": "unauthorized"}, status=401)
        sent = raw[len(self.prefix) :]
        if sent == self.token or _alg(sent) == "none":
            return json_response({"id": 1, "name": "alice", "plan": "pro"})
        return json_response({"error": "bad token"}, status=401)


async def _run_jwt(
    target: FakeTarget,
    endpoint: Endpoint,
    *,
    lookup: Callable[[str], Awaitable[str | None]] | None = None,
) -> list[Finding]:
    executor = HttpExecutor(target.config, transport=target.transport())
    await executor.__aenter__()
    try:
        ctx = CheckContext(
            config=target.config,
            surface=ApiSurface(endpoints=[endpoint]),
            send=executor.send,
            identities=("default",),
            credential_lookup=lookup,
        )
        base = RequestSpec(method=endpoint.method, path=endpoint.path)
        ctx.baselines[endpoint.key] = await executor.send(base)
        case = AttackCase(
            id="case-jwt",
            profile_id="jwt",
            check="jwt",
            endpoint_key=endpoint.key,
            injection=None,
            base_request=base,
        )
        return await JwtCheck().run(case, endpoint, profile("jwt"), ctx)
    finally:
        await executor.aclose()


# --------------------------------------------------------------- #9 tokens


class TestLiveTokens:
    async def test_login_identity_token_tested_via_credential_lookup(self) -> None:
        api = _Api("X-Auth", "Token ")

        async def lookup(identity: str) -> str | None:
            return WEAK if identity == "default" else None

        findings = await _run_jwt(
            FakeTarget(handler=api, config=make_config(auth=LOGIN_AUTH)),
            make_endpoint("GET", "/api/profile", requires_auth=True),
            lookup=lookup,
        )
        assert sorted(f.rule_id for f in findings) == [
            "jwt.alg_none",
            "jwt.weak_secret",
        ]
        forged = [
            r
            for r in api.seen
            if r.url.path == "/api/profile"
            and r.headers.get("x-auth") != f"Token {WEAK}"
        ]
        assert forged, "forged tokens were sent"
        for request in forged:
            # The identity's own header and prefix, and no stray Authorization header.
            assert request.headers["x-auth"].startswith("Token ")
            assert "authorization" not in request.headers

    async def test_login_identity_without_lookup_is_skipped_quietly(self) -> None:
        api = _Api("X-Auth", "Token ")
        findings = await _run_jwt(
            FakeTarget(handler=api, config=make_config(auth=LOGIN_AUTH)),
            make_endpoint("GET", "/api/profile", requires_auth=True),
        )
        assert findings == []
        # Only the login and the baseline: no forged token was sent.
        assert [r.url.path for r in api.seen] == ["/auth/login", "/api/profile"]

    async def test_header_api_key_jwt_uses_its_header_without_prefix(self) -> None:
        api = _Api("X-Api-Key", "")
        auth = {
            "identities": {
                "default": {"type": "api_key", "name": "X-Api-Key", "value": WEAK}
            }
        }
        findings = await _run_jwt(
            FakeTarget(handler=api, config=make_config(auth=auth)),
            make_endpoint("GET", "/api/profile", requires_auth=True),
        )
        assert "jwt.alg_none" in {f.rule_id for f in findings}

    async def test_safe_server_is_not_reported(self) -> None:
        strong = make_jwt("a-long-random-signing-key-that-is-not-in-any-wordlist")

        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get("authorization") == f"Bearer {strong}":
                return json_response({"id": 1})
            return json_response({"error": "unauthorized"}, status=401)

        auth = {"identities": {"default": {"type": "bearer", "token": strong}}}
        findings = await _run_jwt(
            FakeTarget(handler=handler, config=make_config(auth=auth)),
            make_endpoint("GET", "/api/profile", requires_auth=True),
        )
        assert findings == []


class TestIdentityToken:
    def _ctx(self, auth: dict[str, Any], lookup: Any = None) -> CheckContext:
        async def never(spec: RequestSpec) -> Any:
            raise AssertionError("no request expected")

        return CheckContext(
            config=make_config(auth=auth),
            surface=ApiSurface(),
            send=never,
            credential_lookup=lookup,
        )

    async def test_static_fallbacks(self) -> None:
        assert (
            await self._ctx(
                {"identities": {"default": {"type": "bearer", "token": " t1 "}}}
            ).identity_token()
            == "t1"
        )
        header_key = {
            "identities": {
                "default": {"type": "api_key", "name": "X-Key", "value": "k1"}
            }
        }
        assert await self._ctx(header_key).identity_token() == "k1"
        query_key = {
            "identities": {
                "default": {
                    "type": "api_key",
                    "name": "key",
                    "value": "k1",
                    "location": "query",
                }
            }
        }
        assert await self._ctx(query_key).identity_token() is None
        assert await self._ctx(LOGIN_AUTH).identity_token() is None
        assert await self._ctx(LOGIN_AUTH).identity_token("nobody") is None

    async def test_lookup_wins_and_failures_fall_back(self) -> None:
        bearer = {"identities": {"default": {"type": "bearer", "token": "static"}}}

        async def live(identity: str) -> str | None:
            return "live"

        async def broken(identity: str) -> str | None:
            raise RuntimeError("boom")

        async def unknown(identity: str) -> str | None:
            return None

        assert await self._ctx(bearer, live).identity_token() == "live"
        assert await self._ctx(bearer, broken).identity_token() == "static"
        assert await self._ctx(bearer, unknown).identity_token() == "static"

    def test_jwt_claims(self) -> None:
        assert jwt_claims(WEAK)["sub"] == "alice"
        assert jwt_claims("not-a-jwt") == {}
        assert jwt_claims(None) == {}
        assert jwt_claims("a.b!.c") == {}


# ------------------------------------------------------- #15 weak secret once


class TestWeakSecretFinding:
    @pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
    async def test_one_host_wide_finding_with_redacted_secret(self, alg: str) -> None:
        token = make_jwt("changeme", alg)
        auth = {"identities": {"default": {"type": "bearer", "token": token}}}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.headers.get("authorization") == f"Bearer {token}":
                return json_response({"ok": True})
            return json_response({"error": "unauthorized"}, status=401)

        target = FakeTarget(handler=handler, config=make_config(auth=auth))
        ids = set()
        for path in ("/api/a", "/api/b", "/api/c"):
            findings = await _run_jwt(
                target, make_endpoint("GET", path, requires_auth=True)
            )
            assert [f.rule_id for f in findings] == ["jwt.weak_secret"]
            weak = findings[0]
            assert weak.method is None and weak.path is None
            assert "changeme" not in weak.model_dump_json()
            ids.add(weak.id)
        assert len(ids) == 1
