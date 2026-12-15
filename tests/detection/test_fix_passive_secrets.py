"""Regression tests for the passive secrets check (review findings #6, #23).

* #6  — the JWT an authentication flow is supposed to hand out (login / token
  endpoints, token grants, the scanner's own credential echoed back) is not
  reported; ``"type": "service_account"`` alone is not a GCP key. JWTs that
  leak elsewhere are reported at MEDIUM, other credentials stay HIGH.
* #23 — the finding's evidence never carries the raw secret: the attached
  exchange is redacted, in every report format.

Fixtures use only AWS's documented example credentials and runtime-generated
JWTs with fake claims.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.detection.passive.redact import redact_exchange
from chaos_kitten.detection.passive.secrets import SecretsCheck
from chaos_kitten.detection.signatures import find_secrets
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import (
    Exchange,
    RequestRecord,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.models.surface import ApiSurface
from chaos_kitten.reporting import render

AWS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"  # AWS documentation example
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS documentation example
BASE = "http://api.test"


def _enc(data: dict[str, str]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def fake_jwt(sub: str) -> str:
    enc = _enc
    head, body = enc({"alg": "HS256", "typ": "JWT"}), enc({"sub": sub, "scope": "test"})
    sig = base64.urlsafe_b64encode(
        hmac.new(b"fake", f"{head}.{body}".encode(), hashlib.sha256).digest()
    )
    return f"{head}.{body}.{sig.decode().rstrip('=')}"


def _ctx(auth: dict[str, Any] | None = None) -> CheckContext:
    async def never(spec: RequestSpec) -> Any:
        raise AssertionError("passive checks never send")

    raw: dict[str, Any] = {"target": {"base_url": BASE}}
    if auth is not None:
        raw["auth"] = auth
    return CheckContext(
        config=ChaosKittenConfig.model_validate(raw), surface=ApiSurface(), send=never
    )


def _exchange(
    path: str, body: Any, *, method: str = "GET", content_type: str = "application/json"
) -> Exchange:
    text = body if isinstance(body, str) else json.dumps(body)
    return Exchange(
        spec=RequestSpec(method=method, path=path),
        request=RequestRecord(method=method, url=BASE + path),
        response=ResponseRecord(
            status=200, body=text, headers=[("content-type", content_type)]
        ),
    )


def _inspect(
    path: str, body: Any, auth: dict[str, Any] | None = None, **kw: Any
) -> list[Finding]:
    return SecretsCheck().inspect(_exchange(path, body, **kw), _ctx(auth))


# ------------------------------------------------------- #6 expected tokens


class TestIssuedTokens:
    @pytest.mark.parametrize(
        "path",
        ["/auth/login", "/api/v1/oauth/token", "/api/session/refresh", "/signin"],
    )
    def test_token_grant_from_auth_endpoint_is_not_a_leak(self, path: str) -> None:
        body = {
            "access_token": fake_jwt("alice"),
            "refresh_token": fake_jwt("alice-r"),
            "token_type": "Bearer",
        }
        assert _inspect(path, body, method="POST") == []

    def test_configured_login_path_is_an_auth_endpoint(self) -> None:
        auth = {
            "identities": {
                "default": {"type": "login", "login": {"path": "/api/v1/start"}}
            }
        }
        assert (
            _inspect(
                "/api/v1/start",
                {"data": {"value": fake_jwt("alice")}},
                auth,
                method="POST",
            )
            == []
        )

    def test_form_encoded_token_grant(self) -> None:
        body = f"access_token={fake_jwt('alice')}&token_type=bearer&expires_in=3600"
        assert (
            _inspect(
                "/app/landing", body, content_type="application/x-www-form-urlencoded"
            )
            == []
        )

    def test_token_grant_object_outside_auth_paths(self) -> None:
        assert (
            _inspect("/api/me/settings", {"session": {"idToken": fake_jwt("alice")}})
            == []
        )

    def test_own_configured_token_echoed_back(self) -> None:
        mine = fake_jwt("scanner")
        auth = {"identities": {"default": {"type": "bearer", "token": mine}}}
        assert _inspect("/api/debug/whoami", {"user": {"credential": mine}}, auth) == []

    def test_principal_listing_with_service_accounts_is_not_a_gcp_key(self) -> None:
        body = {
            "principals": [
                {"name": "ci-bot", "type": "service_account", "email": "ci@proj.test"}
            ]
        }
        assert _inspect("/api/principals", body) == []


class TestLeakedTokens:
    def test_other_users_tokens_in_a_listing_are_medium(self) -> None:
        body = {
            "users": [
                {"name": "bob", "token": fake_jwt("bob")},
                {"name": "eve", "token": fake_jwt("eve")},
            ]
        }
        findings = _inspect("/api/debug/users", body)
        assert [(f.rule_id, f.severity, f.confidence) for f in findings] == [
            ("secrets.exposed", Severity.MEDIUM, Confidence.TENTATIVE)
        ]

    def test_jwt_in_a_page_is_medium(self) -> None:
        page = f"<html><script>var t = '{fake_jwt('admin')}';</script></html>"
        findings = _inspect("/help", page, content_type="text/html")
        assert [f.severity for f in findings] == [Severity.MEDIUM]

    def test_many_tokens_on_an_auth_path_look_like_a_listing(self) -> None:
        body = {
            "sessions": [{"user": f"u{i}", "jwt": fake_jwt(f"u{i}")} for i in range(5)]
        }
        findings = _inspect("/api/admin/sessions", body)
        assert [f.severity for f in findings] == [Severity.MEDIUM]

    def test_non_jwt_credentials_on_auth_endpoint_stay_high(self) -> None:
        body = {
            "access_token": fake_jwt("alice"),
            "debug": {"aws_access_key_id": AWS_KEY_ID},
        }
        findings = _inspect("/auth/login", body, method="POST")
        assert [f.severity for f in findings] == [Severity.HIGH]
        assert all("JSON Web Token" not in m for m in findings[0].evidence.matched)

    def test_gcp_service_account_key_file_is_reported(self) -> None:
        body = {
            "type": "service_account",
            "project_id": "demo",
            "private_key_id": "0123456789abcdef0123456789abcdef01234567",
            "client_email": "bot@demo.test",
        }
        findings = _inspect("/api/debug/gcp", body)
        assert [f.severity for f in findings] == [Severity.HIGH]
        assert any("GCP Service Account Key" in m for m in findings[0].evidence.matched)


# ------------------------------------------------------------ #23 redaction


class TestEvidenceRedaction:
    def _finding(self) -> Finding:
        config = {
            "aws_access_key_id": AWS_KEY_ID,
            "aws_secret_access_key": AWS_SECRET,
            "region": "eu-west-1",
        }
        exchange = _exchange("/api/debug/config", config)
        assert exchange.request is not None
        exchange.request.url = f"{BASE}/api/debug/config?probe={AWS_KEY_ID}"
        findings = SecretsCheck().inspect(exchange, _ctx())
        assert [f.rule_id for f in findings] == ["secrets.exposed"]
        return findings[0]

    def test_finding_never_contains_the_raw_secret(self) -> None:
        dumped = self._finding().model_dump_json()
        assert AWS_KEY_ID not in dumped
        assert AWS_SECRET not in dumped
        assert AWS_SECRET.replace("/", "\\/") not in dumped
        assert "AKIA…MPLE" in dumped  # the redacted excerpt keeps the oracle readable
        assert "eu-west-1" in dumped  # the rest of the evidence is intact

    @pytest.mark.parametrize("fmt", ["html", "markdown", "sarif", "json"])
    def test_reports_never_contain_the_raw_secret(self, fmt: str) -> None:
        result = ScanResult(id="s1", target=BASE, findings=[self._finding()])
        out = render(result, fmt)
        assert AWS_KEY_ID not in out
        assert AWS_SECRET not in out
        assert AWS_SECRET.replace("/", "\\/") not in out

    def test_redact_exchange_handles_escaped_spellings_and_keeps_original(self) -> None:
        body = json.dumps({"k": AWS_SECRET, "html": f"<b>{AWS_SECRET}</b>"})
        original = _exchange("/x", body)
        copy = redact_exchange(original, {AWS_SECRET: "wJal…EKEY"})
        assert copy.response is not None and original.response is not None
        assert AWS_SECRET.replace("/", "\\/") not in copy.response.body
        assert AWS_SECRET not in copy.response.body
        assert AWS_SECRET in original.response.body  # the scan's own copy is untouched

    def test_hits_carry_their_offset(self) -> None:
        body = f"xx {AWS_KEY_ID} yy"
        hit = next(h for h in find_secrets(body) if h.matched == AWS_KEY_ID)
        assert body[hit.start : hit.start + len(AWS_KEY_ID)] == AWS_KEY_ID
