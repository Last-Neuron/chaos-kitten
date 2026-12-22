"""Regression tests for the BOLA check (review findings #0, #5, #12).

* #0  — no state-changing request (PUT/PATCH/POST/DELETE) is ever replayed in
  non-destructive mode, neither on neighbouring ids nor as ``user_b``; in
  destructive mode the cross-user write targets only the scanner's own object.
* #5  — shared / public objects are not reported as HIGH: an anonymous control
  suppresses public data, and without ownership evidence the cross-user result
  is MEDIUM/TENTATIVE. HIGH/FIRM needs ownership (``/me``, JWT claims) plus a
  refused anonymous control; 429/5xx noise is never proof.
* #12 — object keys that are not named like ids (username, orderNumber, slug…)
  still get the two-identity test on authenticated endpoints.
"""

from __future__ import annotations

import base64
import json

import httpx
import pytest
from conftest import (
    FakeTarget,
    json_response,
    make_config,
    make_endpoint,
    profile,
    run_active,
)

from chaos_kitten.detection.active.access_control import BolaCheck
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter

TOKENS = {"default-token": "alice", "user-b-token": "bob"}
TWO_IDS = {
    "identities": {
        "default": {"type": "bearer", "token": "default-token"},
        "user_b": {"type": "bearer", "token": "user-b-token"},
    }
}
ONE_ID = {"identities": {"default": {"type": "bearer", "token": "default-token"}}}


def _caller(request: httpx.Request) -> str | None:
    auth = request.headers.get("authorization", "")
    return TOKENS.get(auth.removeprefix("Bearer ").strip())


def _ep(method: str, path: str, name: str, *, requires_auth: bool = True) -> Endpoint:
    return make_endpoint(
        method,
        path,
        requires_auth=requires_auth,
        parameters=[Parameter(name=name, location=ParamLocation.PATH, required=True)],
    )


def _spec(method: str, path: str, name: str, value: str) -> RequestSpec:
    spec = RequestSpec(method=method, path=path)
    spec.path_params = {name: value}
    return spec


ME = make_endpoint("GET", "/api/me", requires_auth=True)
USERS = {"alice": {"id": 2, "username": "alice"}, "bob": {"id": 3, "username": "bob"}}


# ----------------------------------------------------------- #0 safe methods


class TestNoWritesInSafeMode:
    @pytest.mark.parametrize("method", ["PUT", "PATCH", "POST", "DELETE"])
    @pytest.mark.parametrize("identities", [("default",), ("default", "user_b")])
    async def test_state_changing_method_sends_nothing(
        self, method: str, identities: tuple[str, ...]
    ) -> None:
        seen: list[tuple[str, str, str | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, request.url.path, _caller(request)))
            return json_response({"id": 2, "name": "carol"})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=_ep(method, "/users/{id}", "id"),
            base_request=_spec(method, "/users/{id}", "id", "2"),
            point=None,
            profile=profile("bola"),
            identities=identities,
        )
        assert findings == []
        # At most the harness's own baseline request reached the server (the
        # executor itself blocks a DELETE baseline in non-destructive mode).
        assert seen in ([], [(method, "/users/2", "alice")])
        assert method == "DELETE" or seen

    async def test_destructive_mode_cross_user_write_targets_own_object_only(
        self,
    ) -> None:
        seen: list[tuple[str, str, str | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append((request.method, request.url.path, _caller(request)))
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"id": 2, "name": "carol"})

        config = make_config(auth=TWO_IDS, safety={"destructive_mode": True})
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=config),
            endpoint=_ep("PUT", "/users/{id}", "id"),
            base_request=_spec("PUT", "/users/{id}", "id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        # Never a neighbouring object; the replay is the same object as user_b.
        assert {path for _, path, _ in seen} == {"/users/2"}
        assert ("PUT", "/users/2", "bob") in seen

    async def test_destructive_mode_single_identity_never_writes_neighbours(
        self,
    ) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            return json_response({"id": 2, "name": "carol"})

        config = make_config(auth=ONE_ID, safety={"destructive_mode": True})
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=config),
            endpoint=_ep("PUT", "/users/{id}", "id"),
            base_request=_spec("PUT", "/users/{id}", "id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert findings == []
        assert seen == ["/users/2"]


# ------------------------------------------------------- #5 shared / public


class TestSharedAndPublicObjects:
    async def test_public_catalog_cross_user_is_not_reported(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return json_response(
                {"id": 7, "name": "Blue mug", "price": 12}
            )  # anyone, even anonymous

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=_ep("GET", "/products/{id}", "id"),
            base_request=_spec("GET", "/products/{id}", "id", "7"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert findings == []

    async def test_public_catalog_enumeration_is_not_reported(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            pid = int(request.url.path.rsplit("/", 1)[-1])
            return json_response(
                {"id": pid, "name": f"product {pid}", "price": pid * 3}
            )

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=ONE_ID)),
            endpoint=_ep("GET", "/products/{id}", "id", requires_auth=False),
            base_request=_spec("GET", "/products/{id}", "id", "7"),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert findings == []

    async def test_shared_authenticated_catalog_is_tentative_medium(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"id": 7, "name": "Internal price list", "price": 12})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=_ep("GET", "/products/{id}", "id"),
            base_request=_spec("GET", "/products/{id}", "id", "7"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        assert findings[0].severity is Severity.MEDIUM
        assert findings[0].confidence is Confidence.TENTATIVE

    async def test_owned_object_proven_via_me_endpoint_is_high_firm(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            who = _caller(request)
            if who is None:
                return json_response({"error": "unauthorized"}, status=401)
            if request.url.path == "/api/me":
                return json_response(USERS[who])
            # The record of user 2 (alice) is served to every authenticated user.
            return json_response(
                {"id": 2, "username": "alice", "email": "alice@example.com"}
            )

        ep = _ep("GET", "/api/users/{user_id}", "user_id")
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=ep,
            base_request=_spec("GET", "/api/users/{user_id}", "user_id", "2"),
            point=None,
            profile=profile("bola"),
            surface=ApiSurface(endpoints=[ep, ME]),
            identities=("default", "user_b"),
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        assert findings[0].severity is Severity.HIGH
        assert findings[0].confidence is Confidence.FIRM
        assert findings[0].parameter == "user_id"

    async def test_owned_object_proven_via_jwt_claims(self) -> None:
        def enc(data: dict[str, str]) -> str:
            return (
                base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
            )

        def jwt(sub: str) -> str:
            return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'sub': sub})}.c2lnbmF0dXJl"

        alice, bob = jwt("alice"), jwt("bob")
        auth = {
            "identities": {
                "default": {"type": "bearer", "token": alice},
                "user_b": {"type": "bearer", "token": bob},
            }
        }

        def handler(request: httpx.Request) -> httpx.Response:
            if not request.headers.get("authorization"):
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"order": 41, "owner": "alice", "total": 99})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=auth)),
            endpoint=_ep("GET", "/orders/{order_id}", "order_id"),
            base_request=_spec("GET", "/orders/{order_id}", "order_id", "41"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert [(f.severity, f.confidence) for f in findings] == [
            (Severity.HIGH, Confidence.FIRM)
        ]

    async def test_object_shared_by_both_identities_stays_tentative(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            who = _caller(request)
            if who is None:
                return json_response({"error": "unauthorized"}, status=401)
            if request.url.path == "/api/me":
                return json_response(USERS[who])
            # A conversation both users take part in: not alice's private object.
            return json_response(
                {"id": 5, "participants": ["alice", "bob"], "topic": "lunch"}
            )

        ep = _ep("GET", "/api/conversations/{conversation_id}", "conversation_id")
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=ep,
            base_request=_spec(
                "GET", "/api/conversations/{conversation_id}", "conversation_id", "5"
            ),
            point=None,
            profile=profile("bola"),
            surface=ApiSurface(endpoints=[ep, ME]),
            identities=("default", "user_b"),
        )
        assert [(f.severity, f.confidence) for f in findings] == [
            (Severity.MEDIUM, Confidence.TENTATIVE)
        ]

    async def test_enforced_authorization_is_not_reported(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            who = _caller(request)
            if who != "alice":
                return json_response({"error": "forbidden"}, status=403)
            return json_response({"id": 2, "username": "alice"})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=_ep("GET", "/api/users/{user_id}", "user_id"),
            base_request=_spec("GET", "/api/users/{user_id}", "user_id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert findings == []

    @pytest.mark.parametrize("status", [429, 503])
    async def test_noisy_anonymous_control_never_confirms(self, status: int) -> None:
        anon_calls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            who = _caller(request)
            if who is None:
                anon_calls.append(request.url.path)
                return json_response({"error": "slow down"}, status=status)
            if request.url.path == "/api/me":
                return json_response(USERS[who])
            return json_response({"id": 2, "username": "alice"})

        ep = _ep("GET", "/api/users/{user_id}", "user_id")
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=ep,
            base_request=_spec("GET", "/api/users/{user_id}", "user_id", "2"),
            point=None,
            profile=profile("bola"),
            surface=ApiSurface(endpoints=[ep, ME]),
            identities=("default", "user_b"),
        )
        # Ownership is proven but the anonymous control is inconclusive: not FIRM.
        assert [(f.severity, f.confidence) for f in findings] == [
            (Severity.MEDIUM, Confidence.TENTATIVE)
        ]
        assert len(anon_calls) == 2  # one retry, then give up

    @pytest.mark.parametrize("status", [429, 500, 401])
    async def test_noisy_user_b_sample_is_not_a_finding(self, status: int) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if _caller(request) == "bob":
                return json_response({"id": 2, "username": "alice"}, status=status)
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"id": 2, "username": "alice"})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=_ep("GET", "/api/users/{user_id}", "user_id"),
            base_request=_spec("GET", "/api/users/{user_id}", "user_id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert findings == []


class TestAdjacentEnumeration:
    async def test_private_neighbours_are_tentative(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            uid = int(request.url.path.rsplit("/", 1)[-1])
            return json_response(
                {"id": uid, "name": f"user {uid}", "email": f"u{uid}@corp.test"}
            )

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=ONE_ID)),
            endpoint=_ep("GET", "/users/{id}", "id"),
            base_request=_spec("GET", "/users/{id}", "id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert [(f.rule_id, f.severity, f.confidence) for f in findings] == [
            ("bola.enumeration", Severity.MEDIUM, Confidence.TENTATIVE)
        ]

    async def test_soft_not_found_with_200_is_not_a_neighbour(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            if request.url.path.endswith("/2"):
                return json_response({"id": 2, "name": "carol", "email": "c@corp.test"})
            return json_response({"error": "not found", "code": 404})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=ONE_ID)),
            endpoint=_ep("GET", "/users/{id}", "id"),
            base_request=_spec("GET", "/users/{id}", "id", "2"),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert findings == []


# ----------------------------------------------------- #12 non-id object keys


class TestNonIdObjectKeys:
    @pytest.mark.parametrize(
        ("path", "name", "value"),
        [
            ("/users/{username}/settings", "username", "alice"),
            ("/orders/{orderNumber}", "orderNumber", "SO-1001"),
            ("/invoices/{invoice_no}", "invoice_no", "INV-7"),
            ("/accounts/{account_number}", "account_number", "DE001"),
            ("/documents/{slug}", "slug", "q3-plan"),
        ],
    )
    async def test_cross_user_runs_for_non_id_keys(
        self, path: str, name: str, value: str
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if _caller(request) is None:
                return json_response({"error": "unauthorized"}, status=401)
            return json_response({"key": value, "owner": "alice", "notes": "private"})

        ep = _ep("GET", path, name)
        assert BolaCheck().applies_to(ep, None, profile("bola"))
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=ep,
            base_request=_spec("GET", path, name, value),
            point=None,
            profile=profile("bola"),
            identities=("default", "user_b"),
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        assert findings[0].parameter == name

    async def test_non_id_key_single_identity_sends_nothing(self) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.url.path)
            return json_response({"slug": "q3-plan", "body": "..."})

        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=ONE_ID)),
            endpoint=_ep("GET", "/documents/{slug}", "slug"),
            base_request=_spec("GET", "/documents/{slug}", "slug", "q3-plan"),
            point=None,
            profile=profile("bola"),
            identities=("default",),
        )
        assert findings == []
        assert seen == ["/documents/q3-plan"]

    async def test_public_non_id_endpoint_is_left_alone(self) -> None:
        """Declared public while other operations need a login: a normal page."""
        seen: list[str | None] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(_caller(request))
            return json_response({"slug": "intro", "text": "hello"})

        ep = _ep("GET", "/docs/{slug}", "slug", requires_auth=False)
        findings = await run_active(
            BolaCheck(),
            target=FakeTarget(handler=handler, config=make_config(auth=TWO_IDS)),
            endpoint=ep,
            base_request=_spec("GET", "/docs/{slug}", "slug", "intro"),
            point=None,
            profile=profile("bola"),
            surface=ApiSurface(endpoints=[ep, ME]),
            identities=("default", "user_b"),
        )
        assert findings == []
        assert seen == ["alice"]  # the baseline only
