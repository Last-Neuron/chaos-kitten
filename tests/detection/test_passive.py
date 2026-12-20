"""Oracle tests for the passive checks.

Passive checks inspect one exchange and must emit stable, deduped findings
without flooding, redact secrets in evidence, and not fire on benign content
(the word "password" in prose, a trace in a sentence).
"""

from __future__ import annotations

import httpx
import pytest
from conftest import FakeTarget, make_config, run_passive

from chaos_kitten.detection.passive.banner import BannerCheck
from chaos_kitten.detection.passive.cookies import InsecureCookiesCheck
from chaos_kitten.detection.passive.errors import VerboseErrorsCheck
from chaos_kitten.detection.passive.headers import SecurityHeadersCheck
from chaos_kitten.detection.passive.secrets import SecretsCheck
from chaos_kitten.detection.passive.sensitive import SensitiveDataCheck
from chaos_kitten.models.http import RequestSpec

SPEC = RequestSpec(method="GET", path="/api/thing")


def _target(response: httpx.Response, **cfg) -> FakeTarget:
    return FakeTarget(handler=lambda request: response, config=make_config(**cfg))


# -------------------------------------------------------------------- headers


class TestSecurityHeaders:
    async def test_flags_missing_x_content_type_options(self) -> None:
        resp = httpx.Response(200, json={"ok": True})
        findings = await run_passive(
            SecurityHeadersCheck(), target=_target(resp), spec=SPEC
        )
        assert [f.rule_id for f in findings] == ["headers.missing"]
        assert findings[0].method is None and findings[0].path is None  # host-wide

    async def test_no_finding_when_headers_present(self) -> None:
        resp = httpx.Response(
            200, json={"ok": True}, headers={"x-content-type-options": "nosniff"}
        )
        findings = await run_passive(
            SecurityHeadersCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []

    async def test_hsts_required_on_https(self) -> None:
        resp = httpx.Response(
            200, json={"ok": True}, headers={"x-content-type-options": "nosniff"}
        )
        target = _target(resp, target={"base_url": "https://target.test"})
        findings = await run_passive(SecurityHeadersCheck(), target=target, spec=SPEC)
        assert findings and "Strict-Transport-Security" in findings[0].evidence.matched


# --------------------------------------------------------------------- secrets


class TestSecrets:
    async def test_flags_aws_credentials_with_redaction(self) -> None:
        body = (
            '{"aws_access_key_id": "AKIAIOSFODNN7EXAMPLE", '
            '"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}'
        )
        resp = httpx.Response(
            200, text=body, headers={"content-type": "application/json"}
        )
        findings = await run_passive(SecretsCheck(), target=_target(resp), spec=SPEC)
        assert [f.rule_id for f in findings] == ["secrets.exposed"]
        joined = " ".join(findings[0].evidence.matched) + findings[0].evidence.summary
        assert "AKIAIOSFODNN7EXAMPLE" not in joined  # value redacted
        assert "AWS" in joined

    async def test_no_finding_on_benign_prose(self) -> None:
        resp = httpx.Response(
            200, text="Your password must be at least 12 characters long."
        )
        findings = await run_passive(SecretsCheck(), target=_target(resp), spec=SPEC)
        assert findings == []


# ------------------------------------------------------------------- sensitive


class TestSensitiveData:
    async def test_flags_password_hash_in_json(self) -> None:
        resp = httpx.Response(
            200,
            json={
                "id": 1,
                "name": "alice",
                "password_hash": "$2b$12$abcdefghiabcdefghi",
            },
        )
        findings = await run_passive(
            SensitiveDataCheck(), target=_target(resp), spec=SPEC
        )
        assert [f.rule_id for f in findings] == ["sensitive_data.exposure"]
        assert "password_hash" in findings[0].evidence.matched

    async def test_no_fp_when_sensitive_word_only_in_description(self) -> None:
        resp = httpx.Response(
            200,
            json={
                "fields": [{"name": "email", "description": "used for password reset"}]
            },
        )
        findings = await run_passive(
            SensitiveDataCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []

    async def test_no_fp_when_sensitive_field_empty(self) -> None:
        resp = httpx.Response(200, json={"password": "", "token": None})
        findings = await run_passive(
            SensitiveDataCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []


# --------------------------------------------------------------------- errors


class TestVerboseErrors:
    async def test_flags_python_traceback(self) -> None:
        body = (
            "Traceback (most recent call last):\n"
            '  File "/app/views.py", line 42, in get\n'
            "    raise ValueError(x)\nValueError: boom"
        )
        resp = httpx.Response(500, text=body)
        findings = await run_passive(
            VerboseErrorsCheck(), target=_target(resp), spec=SPEC
        )
        assert [f.rule_id for f in findings] == ["errors.stack_trace"]
        assert findings[0].path == "/api/thing"  # per-endpoint

    async def test_no_fp_on_prose_mentioning_trace(self) -> None:
        resp = httpx.Response(
            200, text="Please retrace your steps; the error was a typo in your input."
        )
        findings = await run_passive(
            VerboseErrorsCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []


# --------------------------------------------------------------------- banner


class TestBanner:
    async def test_flags_version_banner(self) -> None:
        resp = httpx.Response(
            200, json={"ok": True}, headers={"server": "nginx/1.21.0"}
        )
        findings = await run_passive(BannerCheck(), target=_target(resp), spec=SPEC)
        assert [f.rule_id for f in findings] == ["banner.server"]
        assert findings[0].method is None  # host-wide

    async def test_no_finding_without_version(self) -> None:
        resp = httpx.Response(200, json={"ok": True})
        findings = await run_passive(BannerCheck(), target=_target(resp), spec=SPEC)
        assert findings == []


# -------------------------------------------------------------------- cookies


class TestInsecureCookies:
    async def test_flags_cookie_missing_httponly(self) -> None:
        resp = httpx.Response(
            200, json={"ok": True}, headers=[("set-cookie", "sid=abc; Path=/")]
        )
        findings = await run_passive(
            InsecureCookiesCheck(), target=_target(resp), spec=SPEC
        )
        assert [f.rule_id for f in findings] == ["cookies.insecure"]
        assert findings[0].method is None  # host-wide

    async def test_no_finding_on_hardened_cookie(self) -> None:
        resp = httpx.Response(
            200,
            json={"ok": True},
            headers=[("set-cookie", "sid=abc; Path=/; HttpOnly; SameSite=Strict")],
        )
        findings = await run_passive(
            InsecureCookiesCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []

    @pytest.mark.parametrize(
        "name",
        [
            "XSRF-TOKEN",
            "csrftoken",
            "_csrf",
            "csrf_token",
            "__Host-csrf",
            "csrf_access_token",
            "_xsrf",
        ],
    )
    async def test_csrf_cookie_may_be_readable_by_javascript(self, name: str) -> None:
        """Double-submit anti-CSRF cookies are meant to be read by JS: no HttpOnly needed."""
        resp = httpx.Response(
            200,
            json={"ok": True},
            headers=[("set-cookie", f"{name}=t0k; Path=/; SameSite=Lax")],
        )
        findings = await run_passive(
            InsecureCookiesCheck(), target=_target(resp), spec=SPEC
        )
        assert findings == []

    async def test_csrf_cookie_still_needs_samesite_and_secure(self) -> None:
        resp = httpx.Response(
            200, json={"ok": True}, headers=[("set-cookie", "XSRF-TOKEN=t0k; Path=/")]
        )
        target = _target(resp, target={"base_url": "https://api.test"})
        findings = await run_passive(InsecureCookiesCheck(), target=target, spec=SPEC)
        assert [f.rule_id for f in findings] == ["cookies.insecure"]
        assert findings[0].evidence.matched == ["XSRF-TOKEN: missing SameSite, Secure"]

    @pytest.mark.parametrize(
        "name", ["sid", "session", "notcsrfy", "csrfish_session", "token"]
    )
    async def test_other_cookies_still_need_httponly(self, name: str) -> None:
        resp = httpx.Response(
            200,
            json={"ok": True},
            headers=[("set-cookie", f"{name}=v; Path=/; SameSite=Lax")],
        )
        findings = await run_passive(
            InsecureCookiesCheck(), target=_target(resp), spec=SPEC
        )
        assert findings and findings[0].evidence.matched == [
            f"{name}: missing HttpOnly"
        ]
