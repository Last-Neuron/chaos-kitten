"""Regression tests for the mass-assignment check (review findings #8, #10).

* #10 — a strict API that rejects unknown fields (4xx, or an error/rejection
  subtree echoing them) is not reported.
* #8  — classic cases are found: the attack gets fresh values for unique
  fields (no 409 on signup), and privileged fields that are persisted but not
  echoed are found by a read-back (``Location`` or the item ``GET``) compared
  with an independent reference object.
* safe mode never writes privileged fields into an existing object (a real
  account): an update is tested on an object the check creates itself, or
  skipped with a coverage note.
"""

from __future__ import annotations

import itertools
from typing import Any

import httpx
import pytest
from conftest import (
    FakeTarget,
    json_response,
    make_config,
    make_endpoint,
    profile,
    request_body_json,
    run_active,
)

from chaos_kitten.detection.active.access_control import (
    MASS_ASSIGNMENT_SAFE_SKIP,
    MassAssignmentCheck,
)
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.http import JsonBody, RequestSpec
from chaos_kitten.models.surface import ApiSurface, Parameter, RequestBody


def _body(schema: dict[str, Any]) -> RequestBody:
    return RequestBody.model_validate(
        {"media_type": "application/json", "schema": schema}
    )


SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "email": {"type": "string", "format": "email"},
        "name": {"type": "string"},
        "password": {"type": "string"},
    },
}
CREATE = make_endpoint("POST", "/users", request_body=_body(SCHEMA))
ITEM = make_endpoint(
    "GET",
    "/users/{id}",
    parameters=[Parameter(name="id", location=ParamLocation.PATH, required=True)],
)
ALLOWED = ("email", "name", "password")
DESTRUCTIVE = make_config(safety={"destructive_mode": True})


def _create_spec() -> RequestSpec:
    return RequestSpec(
        method="POST",
        path="/users",
        body=JsonBody(
            value={"email": "user@example.com", "name": "string", "password": "pw"}
        ),
    )


class _Store:
    """A tiny user store; ``vulnerable`` decides whether unknown fields are kept."""

    def __init__(self, *, vulnerable: bool, echo: bool, location: bool = False) -> None:
        self.vulnerable, self.echo, self.location = vulnerable, echo, location
        self.users: dict[int, dict[str, Any]] = {
            1: {"id": 1, "email": "root@corp.test", "role": "user"}
        }
        self.ids = itertools.count(2)
        self.seen: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append((request.method, str(request.url)))
        if request.method == "POST" and request.url.path == "/users":
            body = request_body_json(request) or {}
            if any(u.get("email") == body.get("email") for u in self.users.values()):
                return json_response({"error": "email already registered"}, status=409)
            kept = (
                body
                if self.vulnerable
                else {k: v for k, v in body.items() if k in ALLOWED}
            )
            user = {"role": "user", "active": True, **kept, "id": next(self.ids)}
            user.pop("password", None)
            self.users[user["id"]] = user
            headers = {"location": f"/users/{user['id']}"} if self.location else {}
            return json_response(
                user if self.echo else {"id": user["id"]}, status=201, **headers
            )
        if request.method == "GET" and request.url.path.startswith("/users/"):
            found = self.users.get(int(request.url.path.rsplit("/", 1)[-1]))
            return (
                json_response(found)
                if found
                else json_response({"error": "not found"}, status=404)
            )
        return json_response({"error": "nope"}, status=405)


async def _run(
    handler: Any, *, surface: ApiSurface | None = None, **config: Any
) -> list[Any]:
    return await run_active(
        MassAssignmentCheck(),
        target=FakeTarget(handler=handler, config=make_config(**config)),
        endpoint=CREATE,
        base_request=_create_spec(),
        point=None,
        profile=profile("mass-assignment"),
        surface=surface,
    )


# --------------------------------------------------------- #10 strict APIs


class TestRejectedFields:
    @pytest.mark.parametrize("status", [400, 422])
    async def test_error_echo_of_unknown_fields_is_not_acceptance(
        self, status: int
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            unknown = {k: v for k, v in body.items() if k not in ALLOWED}
            if unknown:
                return json_response(
                    {"message": "unknown fields", **unknown}, status=status
                )
            return json_response({"id": 9, **body}, status=201)

        assert await _run(handler) == []

    async def test_rejection_subtree_in_2xx_is_not_acceptance(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            safe = {k: v for k, v in body.items() if k in ALLOWED}
            rejected = {k: v for k, v in body.items() if k not in ALLOWED}
            return json_response(
                {"created": True, **safe, "ignored_fields": rejected}, status=201
            )

        assert await _run(handler) == []

    async def test_echo_is_still_reported(self) -> None:
        store = _Store(vulnerable=True, echo=True)
        findings = await _run(store)
        assert [f.rule_id for f in findings] == ["mass_assignment.reflected"]
        assert (findings[0].severity, findings[0].confidence) == (
            Severity.HIGH,
            Confidence.FIRM,
        )


# ------------------------------------------------- #8 unique values, read-back


class TestUniqueValues:
    async def test_signup_attack_uses_fresh_unique_values(self) -> None:
        store = _Store(vulnerable=True, echo=True)
        findings = await _run(store)
        assert [f.rule_id for f in findings] == ["mass_assignment.reflected"]
        attack = findings[0].evidence.exchanges[0]
        sent = attack.request.body if attack.request is not None else ""
        assert "user@example.com" not in str(
            sent
        )  # a fresh, unique email avoided the 409

    async def test_constrained_unique_fields_keep_their_valid_value(self) -> None:
        from chaos_kitten.detection.active.access_control import _uniquified

        schema = {
            "properties": {"username": {"type": "string", "pattern": "^[a-z]{3,8}$"}}
        }
        assert _uniquified({"username": "alice"}, schema, "ck123") == {
            "username": "alice"
        }
        email = _uniquified({"email": "a@corp.test"}, {}, "ck123")["email"]
        assert email == "ck123@corp.test"


class TestReadBack:
    async def test_persisted_but_not_echoed_is_found_via_item_get(self) -> None:
        store = _Store(vulnerable=True, echo=False)
        findings = await _run(store, surface=ApiSurface(endpoints=[CREATE, ITEM]))
        assert [f.rule_id for f in findings] == ["mass_assignment.persisted"]
        assert (findings[0].severity, findings[0].confidence) == (
            Severity.HIGH,
            Confidence.FIRM,
        )
        assert "role" in findings[0].evidence.matched
        # Server defaults shared by every new object (active=true) are not blamed.
        assert "active" not in findings[0].evidence.matched

    async def test_persisted_but_not_echoed_is_found_via_location(self) -> None:
        store = _Store(vulnerable=True, echo=False, location=True)
        findings = await _run(store)  # no item GET in the surface: Location is used
        assert [f.rule_id for f in findings] == ["mass_assignment.persisted"]

    async def test_safe_store_with_read_back_is_not_reported(self) -> None:
        store = _Store(vulnerable=False, echo=False, location=True)
        assert await _run(store, surface=ApiSurface(endpoints=[CREATE, ITEM])) == []

    async def test_cross_origin_location_is_never_followed(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.host == "target.test", f"left the target: {request.url}"
            return json_response(
                {"id": 5}, status=201, location="http://elsewhere.test/users/5"
            )

        assert await _run(handler) == []

    async def test_update_persisted_silently_is_found(self) -> None:
        user = {"id": 4, "name": "carol", "role": "user"}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "PUT":
                user.update(
                    request_body_json(request) or {}
                )  # vulnerable: binds everything
                return httpx.Response(204)
            return json_response(user)

        schema = {"type": "object", "properties": {"name": {"type": "string"}}}
        put = make_endpoint(
            "PUT",
            "/users/{id}",
            parameters=[
                Parameter(name="id", location=ParamLocation.PATH, required=True)
            ],
            request_body=_body(schema),
        )
        spec = RequestSpec(
            method="PUT", path="/users/{id}", body=JsonBody(value={"name": "carol"})
        )
        spec.path_params = {"id": "4"}
        findings = await run_active(
            MassAssignmentCheck(),
            # Updating an object the scan did not create needs destructive mode.
            target=FakeTarget(handler=handler, config=DESTRUCTIVE),
            endpoint=put,
            base_request=spec,
            point=None,
            profile=profile("mass-assignment"),
            surface=ApiSurface(endpoints=[put, ITEM]),
        )
        assert [f.rule_id for f in findings] == ["mass_assignment.persisted"]

    async def test_update_ignoring_unknown_fields_is_not_reported(self) -> None:
        user = {"id": 4, "name": "carol", "role": "user"}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "PUT":
                body = request_body_json(request) or {}
                user["name"] = body.get("name", user["name"])
                return httpx.Response(204)
            return json_response(user)

        schema = {"type": "object", "properties": {"name": {"type": "string"}}}
        put = make_endpoint(
            "PUT",
            "/users/{id}",
            parameters=[
                Parameter(name="id", location=ParamLocation.PATH, required=True)
            ],
            request_body=_body(schema),
        )
        spec = RequestSpec(
            method="PUT", path="/users/{id}", body=JsonBody(value={"name": "carol"})
        )
        spec.path_params = {"id": "4"}
        findings = await run_active(
            MassAssignmentCheck(),
            # Updating an object the scan did not create needs destructive mode.
            target=FakeTarget(handler=handler, config=DESTRUCTIVE),
            endpoint=put,
            base_request=spec,
            point=None,
            profile=profile("mass-assignment"),
            surface=ApiSurface(endpoints=[put, ITEM]),
        )
        assert findings == []


# ------------------------------------------------------- safe-mode updates


def _put_users() -> tuple[Any, RequestSpec]:
    schema = {"type": "object", "properties": {"name": {"type": "string"}}}
    put = make_endpoint(
        "PUT",
        "/users/{id}",
        parameters=[Parameter(name="id", location=ParamLocation.PATH, required=True)],
        request_body=_body(schema),
    )
    spec = RequestSpec(
        method="PUT", path="/users/{id}", body=JsonBody(value={"name": "carol"})
    )
    spec.path_params = {"id": "4"}  # the spec example: somebody's real account
    return put, spec


class _BindingUsers:
    """``/users``: a create step and an update that binds every field (vulnerable)."""

    def __init__(self) -> None:
        self.users: dict[int, dict[str, Any]] = {
            4: {"id": 4, "name": "carol", "email": "carol@corp.test", "role": "user"}
        }
        self.ids = itertools.count(5)
        self.writes: list[tuple[str, str, dict[str, Any]]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = request_body_json(request) or {}
        if request.method in ("POST", "PUT"):
            self.writes.append((request.method, request.url.path, dict(body)))
        if request.method == "POST" and request.url.path == "/users":
            user = {"role": "user", **body, "id": next(self.ids)}
            user.pop("password", None)
            self.users[user["id"]] = user
            return json_response({"id": user["id"]}, status=201)
        user_id = int(request.url.path.rsplit("/", 1)[-1])
        found = self.users.get(user_id)
        if found is None:
            return json_response({"error": "not found"}, status=404)
        if request.method == "PUT":
            found.update(body)
            return httpx.Response(204)
        return json_response(found)


class TestSafeModeUpdates:
    async def test_an_existing_object_never_gets_privileged_fields(self) -> None:
        api = _BindingUsers()
        put, spec = _put_users()
        notes: list[str] = []
        findings = await run_active(
            MassAssignmentCheck(),
            target=FakeTarget(handler=api),  # safe mode (the default)
            endpoint=put,
            base_request=spec,
            point=None,
            profile=profile("mass-assignment"),
            surface=ApiSurface(endpoints=[put, ITEM]),  # no POST /users
            notes=notes,
        )
        assert findings == []
        assert api.users[4]["role"] == "user"
        # Only the harness's benign baseline (the baseline phase) wrote user 4.
        assert [w for w in api.writes if set(w[2]) - {"name"}] == []
        assert notes == [MASS_ASSIGNMENT_SAFE_SKIP]

    async def test_safe_mode_tests_the_update_on_an_object_it_created(self) -> None:
        api = _BindingUsers()
        put, spec = _put_users()
        findings = await run_active(
            MassAssignmentCheck(),
            target=FakeTarget(handler=api),
            endpoint=put,
            base_request=spec,
            point=None,
            profile=profile("mass-assignment"),
            surface=ApiSurface(endpoints=[CREATE, put, ITEM]),
        )
        assert [f.rule_id for f in findings] == ["mass_assignment.persisted"]
        assert api.users[4]["role"] == "user"  # the real account is untouched
        privileged = [w for w in api.writes if w[0] == "PUT" and set(w[2]) - {"name"}]
        assert privileged, "the update was not tested at all"
        created = {f"/users/{i}" for i in api.users if i != 4}
        assert {path for _, path, _ in privileged} <= created

    async def test_destructive_mode_updates_the_example_object(self) -> None:
        api = _BindingUsers()
        put, spec = _put_users()
        findings = await run_active(
            MassAssignmentCheck(),
            target=FakeTarget(handler=api, config=DESTRUCTIVE),
            endpoint=put,
            base_request=spec,
            point=None,
            profile=profile("mass-assignment"),
            surface=ApiSurface(endpoints=[CREATE, put, ITEM]),
        )
        assert [f.rule_id for f in findings] == ["mass_assignment.persisted"]
        assert not [w for w in api.writes if w[0] == "POST"]  # no create needed
