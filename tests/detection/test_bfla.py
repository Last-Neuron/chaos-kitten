"""The BFLA check: administrator functions called by an ordinary user."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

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

from chaos_kitten.detection.active.function_access import BflaCheck, admin_only_reason
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import Endpoint

TOKENS = {"alice-t": "alice", "bob-t": "bob", "root-t": "root"}
ALICE = {"type": "bearer", "token": "alice-t"}
BOB = {"type": "bearer", "token": "bob-t"}
ROOT = {"type": "bearer", "token": "root-t", "role": "admin"}
REPORT = {"revenue": 48213.5, "customers": ["Biscuit & Sons", "Mittens Ltd"]}

Handler = Callable[[str | None, httpx.Request], httpx.Response]


def _signed_in_only(who: str | None, request: httpx.Request) -> httpx.Response:
    """The bug: any signed-in caller gets the report."""
    return json_response(REPORT) if who else json_response({"error": "no"}, 401)


def _admins_only(who: str | None, request: httpx.Request) -> httpx.Response:
    if who is None:
        return json_response({"error": "login"}, 401)
    if who != "root":
        return json_response({"error": "forbidden"}, 403)
    return json_response(REPORT)


async def check(
    handler: Handler,
    *,
    identities: dict[str, Any],
    endpoint: Endpoint | None = None,
    seen: list[tuple[str, str | None]] | None = None,
    **config: Any,
) -> list[Finding]:
    def handle(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who = TOKENS.get(token.strip())
        if seen is not None:
            seen.append((request.method, who))
        return handler(who, request)

    auth = {"identities": identities, **config.pop("auth", {})}
    target = endpoint or make_endpoint("GET", "/api/admin/report", requires_auth=True)
    return await run_active(
        BflaCheck(),
        target=FakeTarget(handler=handle, config=make_config(auth=auth, **config)),
        endpoint=target,
        base_request=RequestSpec(method=target.method, path=target.path),
        point=None,
        profile=profile("bfla"),
        identities=tuple(identities),
    )


# ------------------------------------------------------------------- reported


async def test_with_an_admin_identity_it_is_firm() -> None:
    (finding,) = await check(
        _signed_in_only, identities={"default": ALICE, "boss": ROOT}
    )
    assert (finding.rule_id, finding.severity, finding.confidence) == (
        "bfla.admin_function",
        Severity.HIGH,
        Confidence.FIRM,
    )
    assert finding.owasp[0].startswith("API5:2023")
    assert "the same data as 'boss'" in finding.evidence.matched
    assert "HTTP 401 without credentials" in finding.evidence.matched


async def test_without_an_admin_identity_it_is_tentative() -> None:
    (finding,) = await check(_signed_in_only, identities={"default": ALICE})
    assert (finding.severity, finding.confidence) == (
        Severity.MEDIUM,
        Confidence.TENTATIVE,
    )
    assert "auth.admin_only" in finding.description


async def test_the_config_can_name_the_operation() -> None:
    endpoint = make_endpoint("GET", "/internal/report", requires_auth=True)
    assert (
        await check(_signed_in_only, identities={"default": ALICE}, endpoint=endpoint)
        == []
    )
    (finding,) = await check(
        _signed_in_only,
        identities={"default": ALICE},
        endpoint=endpoint,
        auth={"admin_only": ["* /internal/*"]},
    )
    assert finding.confidence is Confidence.FIRM


async def test_when_default_is_the_admin_the_other_user_is_tried() -> None:
    seen: list[tuple[str, str | None]] = []
    (finding,) = await check(
        _signed_in_only, identities={"default": ROOT, "user_b": BOB}, seen=seen
    )
    assert finding.confidence is Confidence.FIRM
    assert "'user_b'" in finding.evidence.summary
    assert ("GET", "bob") in seen


async def test_a_listed_operation_that_is_public_and_says_so_is_reported() -> None:
    (finding,) = await check(
        lambda who, request: json_response(REPORT),
        identities={"default": ALICE},
        endpoint=make_endpoint("GET", "/internal/report"),
        auth={"admin_only": ["/internal/*"]},
    )
    assert "the same data without credentials" in finding.evidence.matched


# --------------------------------------------------------------- not reported


async def test_a_role_check_is_respected() -> None:
    assert await check(_admins_only, identities={"default": ALICE, "boss": ROOT}) == []
    assert await check(_admins_only, identities={"default": ROOT, "user_b": BOB}) == []


async def test_missing_authentication_is_left_to_its_own_check() -> None:
    assert (
        await check(
            lambda who, request: json_response(REPORT),
            identities={"default": ALICE, "boss": ROOT},
        )
        == []
    )


async def test_each_role_with_its_own_view_is_fine() -> None:
    def handler(who: str | None, request: httpx.Request) -> httpx.Response:
        if who is None:
            return json_response({}, 401)
        everything = {"tickets": [{"id": n, "title": f"case {n}"} for n in range(40)]}
        return json_response(everything if who == "root" else {"tickets": []})

    assert await check(handler, identities={"default": ALICE, "boss": ROOT}) == []


@pytest.mark.parametrize(
    "body",
    [
        {"error": "forbidden"},
        {"success": False, "reason": "x"},
        {"message": "Access denied"},
    ],
)
async def test_a_refusal_with_http_200(body: dict[str, Any]) -> None:
    def handler(who: str | None, request: httpx.Request) -> httpx.Response:
        return json_response(REPORT if who == "root" else body)

    assert await check(handler, identities={"default": ALICE}) == []


async def test_only_admins_configured_means_nothing_to_test() -> None:
    seen: list[tuple[str, str | None]] = []
    assert await check(_signed_in_only, identities={"default": ROOT}, seen=seen) == []


# --------------------------------------------------------------------- safety


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
async def test_writes_are_not_replayed_in_safe_mode(method: str) -> None:
    seen: list[tuple[str, str | None]] = []
    findings = await check(
        _signed_in_only,
        identities={"default": ALICE, "user_b": BOB, "boss": ROOT},
        endpoint=make_endpoint(method, "/api/admin/jobs", requires_auth=True),
        seen=seen,
    )
    # Only the harness's own baseline (a DELETE is not even sent).
    assert seen == ([] if method == "DELETE" else [(method, "alice")])
    assert [f.confidence for f in findings] == (
        [] if method == "DELETE" else [Confidence.TENTATIVE]
    )


async def test_destructive_mode_replays_writes() -> None:
    seen: list[tuple[str, str | None]] = []
    (finding,) = await check(
        _signed_in_only,
        identities={"default": ALICE, "boss": ROOT},
        endpoint=make_endpoint("POST", "/api/admin/jobs", requires_auth=True),
        seen=seen,
        safety={"destructive_mode": True},
    )
    assert finding.confidence is Confidence.FIRM
    assert [who for _, who in seen] == ["alice", None, "root"]


# --------------------------------------------------- what is an admin function


def _endpoint(path: str = "/x", **fields: Any) -> Endpoint:
    return Endpoint(method="GET", path=path, **fields)


@pytest.mark.parametrize(
    "endpoint",
    [
        _endpoint("/api/admin/users"),
        _endpoint("/admin-console/jobs"),
        _endpoint("/backoffice/orders"),
        _endpoint(tags=["Admin"]),
        _endpoint(operation_id="adminListUsers"),
        _endpoint(
            security=[["oauth"]], security_requirements=[{"oauth": ["users:admin"]}]
        ),
    ],
)
def test_the_description_names_admin_functions(endpoint: Endpoint) -> None:
    reason = admin_only_reason(endpoint, [])
    assert reason is not None
    assert reason[1] is False


@pytest.mark.parametrize(
    "endpoint",
    [
        _endpoint("/api/users"),
        _endpoint("/teams/{team_id}/admins"),
        _endpoint("/files/{admin}"),
        _endpoint("/administrative-divisions"),
        _endpoint(operation_id="contactAdmin"),
        _endpoint(tags=["users"], summary="Not for admin"),
    ],
)
def test_other_operations_are_not(endpoint: Endpoint) -> None:
    assert admin_only_reason(endpoint, []) is None


# ----------------------------------------------------------- the second user


async def test_an_admin_is_never_the_second_user() -> None:
    """An administrator may read everybody's objects: that is not a BOLA."""
    from chaos_kitten.detection.active.access_control import BolaCheck
    from chaos_kitten.models.common import ParamLocation
    from chaos_kitten.models.surface import Parameter

    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who = TOKENS.get(token.strip())
        seen.append(who)
        if who not in ("alice", "root") or request.url.path != "/orders/7":
            return json_response({"error": "no"}, 404)
        return json_response({"id": 7, "owner": "alice", "total": 12})

    spec = RequestSpec(method="GET", path="/orders/{id}")
    spec.path_params = {"id": "7"}
    findings = await run_active(
        BolaCheck(),
        target=FakeTarget(
            handler=handler,
            config=make_config(auth={"identities": {"default": ALICE, "boss": ROOT}}),
        ),
        endpoint=make_endpoint(
            "GET",
            "/orders/{id}",
            requires_auth=True,
            parameters=[
                Parameter(name="id", location=ParamLocation.PATH, required=True)
            ],
        ),
        base_request=spec,
        point=None,
        profile=profile("bola"),
        identities=("default", "boss"),
    )
    assert findings == []
    assert "root" not in seen
