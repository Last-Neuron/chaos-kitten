"""Oracle tests for the endpoint-scoped active checks.

Access control (missing auth, BOLA, mass assignment), misconfiguration (CORS,
HTTP methods) and JWT validation, plus the generic matcher check. Each proves a
true positive on a vulnerable mock and no false positive on the safe control.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import httpx
from conftest import (
    FakeTarget,
    json_response,
    make_config,
    make_endpoint,
    point,
    profile,
    request_body_json,
    run_active,
    text_response,
)

from chaos_kitten.detection.active.access_control import (
    AuthMissingCheck,
    BolaCheck,
    MassAssignmentCheck,
)
from chaos_kitten.detection.active.generic import GenericCheck
from chaos_kitten.detection.active.jwt import JwtCheck
from chaos_kitten.detection.active.misconfig import (
    CorsCheck,
    HttpMethodsCheck,
    RateLimitCheck,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.http import JsonBody, RequestSpec
from chaos_kitten.models.profile import AttackProfile, Matcher, ProfilePayload
from chaos_kitten.models.surface import Parameter, RequestBody

BEARER = {"identities": {"default": {"type": "bearer", "token": "default-token"}}}
TWO_IDS = {
    "identities": {
        "default": {"type": "bearer", "token": "default-token"},
        "user_b": {"type": "bearer", "token": "user-b-token"},
    }
}


def _has_auth(request: httpx.Request) -> bool:
    return bool(request.headers.get("authorization"))


# ---------------------------------------------------------------- missing auth


class TestAuthMissing:
    def _ep(self):
        return make_endpoint("GET", "/api/admin/users", requires_auth=True)

    def _base(self):
        return RequestSpec(method="GET", path="/api/admin/users")

    async def test_true_positive(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return json_response(
                {"users": ["admin", "alice", "bob"]}
            )  # served with or without creds

        findings = await run_active(
            AuthMissingCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=BEARER)),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("auth-missing"),
        )
        assert [f.rule_id for f in findings] == ["auth.missing"]
        assert findings[0].severity is Severity.HIGH

    async def test_no_fp_when_unauth_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if not _has_auth(request):
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"users": ["admin"]})

        findings = await run_active(
            AuthMissingCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=BEARER)),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("auth-missing"),
        )
        assert findings == []


# ------------------------------------------------------------------------- BOLA


class TestBola:
    def _ep(self):
        return make_endpoint(
            "GET",
            "/api/users/{user_id}",
            requires_auth=True,
            parameters=[Parameter(name="user_id", location="path", required=True)],
        )

    def _base(self):
        spec = RequestSpec(method="GET", path="/api/users/{user_id}")
        spec.path_params = {"user_id": "2"}
        return spec

    async def test_true_positive_cross_user(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            # Any authenticated identity can read user 2's record -> no object check.
            # Anonymous callers are refused, so the record is not simply public.
            if not _has_auth(request):
                return json_response({"error": "unauthorized"}, status=401)
            return json_response(
                {"id": 2, "name": "alice", "email": "alice@example.com"}
            )

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        assert findings[0].parameter == "user_id"

    async def test_no_fp_when_adjacent_ids_404(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            uid = request.url.path.rsplit("/", 1)[-1]
            if uid == "2":
                return json_response({"id": 2, "name": "alice"})
            return json_response({"error": "not found"}, status=404)

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=BEARER)),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert findings == []


# -------------------------------------------------------------- mass assignment


class TestMassAssignment:
    def _ep(self):
        schema = {
            "type": "object",
            "properties": {
                "username": {"type": "string"},
                "password": {"type": "string"},
            },
        }
        return make_endpoint(
            "POST",
            "/api/register",
            request_body=RequestBody(media_type="application/json", json_schema=schema),
        )

    def _base(self):
        return RequestSpec(
            method="POST",
            path="/api/register",
            body=JsonBody(value={"username": "bob", "password": "pw"}),
        )

    async def test_true_positive(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            return json_response({"created": True, **body})  # echoes whatever was sent

        findings = await run_active(
            MassAssignmentCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("mass-assignment"),
        )
        assert [f.rule_id for f in findings] == ["mass_assignment.reflected"]

    async def test_no_fp_when_privileged_fields_ignored(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            # Server strips anything not in the declared schema.
            safe = {k: v for k, v in body.items() if k in ("username", "password")}
            return json_response({"created": True, **safe})

        findings = await run_active(
            MassAssignmentCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._ep(),
            base_request=self._base(),
            point=None,
            profile=profile("mass-assignment"),
        )
        assert findings == []


# ------------------------------------------------------------------------- CORS


class TestCors:
    async def test_true_positive_reflected_with_credentials(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            origin = request.headers.get("origin", "")
            return json_response(
                {"ok": True},
                **{
                    "access-control-allow-origin": origin,
                    "access-control-allow-credentials": "true",
                },
            )

        findings = await run_active(
            CorsCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/me"),
            base_request=RequestSpec(method="GET", path="/api/me"),
            point=None,
            profile=profile("cors"),
        )
        assert [f.rule_id for f in findings] == ["cors.reflected_origin"]
        assert findings[0].method is None and findings[0].path is None  # host-wide

    async def test_no_fp_on_fixed_allowlist(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return json_response(
                {"ok": True},
                **{
                    "access-control-allow-origin": "https://trusted.example.com",
                    "access-control-allow-credentials": "true",
                },
            )

        findings = await run_active(
            CorsCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/me"),
            base_request=RequestSpec(method="GET", path="/api/me"),
            point=None,
            profile=profile("cors"),
        )
        assert findings == []


# ------------------------------------------------------------------ http methods


class TestHttpMethods:
    async def test_true_positive_trace_enabled(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method in ("TRACE", "TRACK"):
                # A real TRACE: the request (line + headers) is echoed back.
                echoed = "".join(f"{k}: {v}\r\n" for k, v in request.headers.items())
                return text_response(
                    f"{request.method} {request.url.path} HTTP/1.1\r\n{echoed}",
                    status=200,
                    content_type="message/http",
                )
            return json_response({"ok": True})

        findings = await run_active(
            HttpMethodsCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/thing"),
            base_request=RequestSpec(method="GET", path="/api/thing"),
            point=None,
            profile=profile("http-methods"),
        )
        assert findings and findings[0].rule_id.startswith("http_methods.")
        assert findings[0].method is None and findings[0].path is None  # host-wide

    async def test_no_fp_when_trace_rejected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method in ("TRACE", "TRACK"):
                return json_response({"error": "method not allowed"}, status=405)
            return json_response({"ok": True})

        findings = await run_active(
            HttpMethodsCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/thing"),
            base_request=RequestSpec(method="GET", path="/api/thing"),
            point=None,
            profile=profile("http-methods"),
        )
        assert findings == []


# ------------------------------------------------------------------- rate limit


class TestRateLimit:
    async def test_true_positive_no_throttle_at_high_intensity(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return json_response({"error": "bad credentials"}, status=401)  # never 429

        findings = await run_active(
            RateLimitCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST", path="/api/login", body=JsonBody(value={"u": "a"})
            ),
            point=None,
            profile=profile("rate-limit"),
            intensity="high",
        )
        assert [f.rule_id for f in findings] == ["rate_limit.missing"]

    async def test_skipped_at_medium_intensity(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return json_response({"error": "bad credentials"}, status=401)

        findings = await run_active(
            RateLimitCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST", path="/api/login", body=JsonBody(value={"u": "a"})
            ),
            point=None,
            profile=profile("rate-limit"),
            intensity="medium",
        )
        assert findings == []

    async def test_no_fp_when_throttled(self) -> None:
        state = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            state["n"] += 1
            if state["n"] > 3:
                return json_response({"error": "slow down"}, status=429)
            return json_response({"error": "bad credentials"}, status=401)

        findings = await run_active(
            RateLimitCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST", path="/api/login", body=JsonBody(value={"u": "a"})
            ),
            point=None,
            profile=profile("rate-limit"),
            intensity="high",
        )
        assert findings == []


# -------------------------------------------------------------------------- JWT


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _make_jwt(payload: dict, secret: str, alg: str = "HS256") -> str:
    header = {"alg": alg, "typ": "JWT"}
    h = _b64(json.dumps(header, separators=(",", ":")).encode())
    p = _b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64(sig)}"


def _jwt_alg(token: str) -> str | None:
    try:
        seg = token.split(".")[0]
        seg += "=" * (-len(seg) % 4)
        return json.loads(base64.urlsafe_b64decode(seg)).get("alg")
    except Exception:  # noqa: BLE001
        return None


class TestJwt:
    async def test_alg_none_and_weak_secret(self) -> None:
        real = _make_jwt({"sub": "alice", "role": "user"}, "secret")
        cfg = make_config(
            auth={"identities": {"default": {"type": "bearer", "token": real}}}
        )

        def handler(request: httpx.Request) -> httpx.Response:
            token = (
                request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            )
            if (
                token == real or _jwt_alg(token) == "none"
            ):  # fails to verify the signature
                return json_response({"sub": "alice", "role": "user"})
            return json_response({"error": "invalid token"}, status=401)

        findings = await run_active(
            JwtCheck(),
            target=FakeTarget(handler=handler, config=cfg),
            endpoint=make_endpoint("GET", "/api/me", requires_auth=True),
            base_request=RequestSpec(method="GET", path="/api/me"),
            point=None,
            profile=profile("jwt"),
        )
        rule_ids = {f.rule_id for f in findings}
        assert "jwt.weak_secret" in rule_ids
        assert "jwt.alg_none" in rule_ids

    async def test_no_fp_when_signature_verified(self) -> None:
        real = _make_jwt(
            {"sub": "alice"}, "a-very-strong-unguessable-secret-0xdeadbeef"
        )
        cfg = make_config(
            auth={"identities": {"default": {"type": "bearer", "token": real}}}
        )

        def handler(request: httpx.Request) -> httpx.Response:
            token = (
                request.headers.get("authorization", "").removeprefix("Bearer ").strip()
            )
            if token == real:  # only the correctly-signed token is accepted
                return json_response({"sub": "alice"})
            return json_response({"error": "invalid token"}, status=401)

        findings = await run_active(
            JwtCheck(),
            target=FakeTarget(handler=handler, config=cfg),
            endpoint=make_endpoint("GET", "/api/me", requires_auth=True),
            base_request=RequestSpec(method="GET", path="/api/me"),
            point=None,
            profile=profile("jwt"),
        )
        assert findings == []


# ----------------------------------------------------------------------- generic


def _generic_profile(matchers: list[Matcher], **over) -> AttackProfile:
    data = {
        "id": "test-generic",
        "name": "Test Generic",
        "category": "other",
        "check": "generic",
        "severity": Severity.HIGH,
        "confidence": Confidence.FIRM,
        "description": "A test generic profile.",
        "remediation": "Fix it.",
        "payloads": [ProfilePayload(value="PAYLOAD")],
        "matchers": matchers,
    }
    data.update(over)
    return AttackProfile.model_validate(data)


class TestGeneric:
    async def test_status_only_match_capped_at_info(self) -> None:
        prof = _generic_profile([Matcher(type="status", values=["500"])])

        def handler(request: httpx.Request) -> httpx.Response:
            if "PAYLOAD" in (request.url.query.decode() or ""):
                return text_response("boom", status=500)
            return text_response("ok", status=200)

        findings = await run_active(
            GenericCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/thing"),
            base_request=RequestSpec(
                method="GET", path="/api/thing", query=[("x", "benign")]
            ),
            point=point("query", "x"),
            profile=prof,
        )
        assert len(findings) == 1
        assert findings[0].severity is Severity.INFO
        assert findings[0].confidence is Confidence.TENTATIVE

    async def test_content_match_uses_profile_severity(self) -> None:
        prof = _generic_profile(
            [Matcher(type="word", values=["deserialization error"])]
        )

        def handler(request: httpx.Request) -> httpx.Response:
            if "PAYLOAD" in (request.url.query.decode() or ""):
                return text_response(
                    "java.io deserialization error at ObjectInputStream", status=200
                )
            return text_response("ok", status=200)

        findings = await run_active(
            GenericCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/thing"),
            base_request=RequestSpec(
                method="GET", path="/api/thing", query=[("x", "benign")]
            ),
            point=point("query", "x"),
            profile=prof,
        )
        assert len(findings) == 1
        assert findings[0].severity is Severity.HIGH
