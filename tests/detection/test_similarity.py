"""The shared response-similarity oracle (``detection.base.similarity``).

Every "same answer / same object" decision (missing auth, BOLA, JWT, the
stateful phase and the boolean SQL/NoSQL differential) goes through one
linear-time comparison. ``difflib.SequenceMatcher`` used to sit behind most of
them and needed ~30 s on a 2 MiB repetitive body chosen by the target. The
replacement must keep the oracles' thresholds (0.9 / 0.95 / 0.98) meaningful:
another user's record of the same shape is *not* "the same object".
"""

from __future__ import annotations

import json
import time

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

from chaos_kitten.detection.active.access_control import AuthMissingCheck, BolaCheck
from chaos_kitten.detection.active.differential import body_similarity
from chaos_kitten.detection.base import similarity
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import ApiSurface, Parameter

SIZE = 2 * 1024 * 1024
#: Generous: the old quadratic comparison needed tens of seconds here.
LIMIT_S = 1.0

ALICE = {"id": 2, "username": "alice", "email": "alice@example.com", "role": "user"}
BOB = {"id": 3, "username": "bob", "email": "bob@example.com", "role": "user"}
ALICE_FULL = {
    **ALICE,
    "password_hash": "5f4dcc3b5aa765d61d8327deb882cf99",
    "created_at": "2026-01-01T10:00:00Z",
}
BOB_FULL = {
    **BOB,
    "password_hash": "e99a18c428cb38d5f260853678922e03",
    "created_at": "2026-01-02T11:00:00Z",
}


def test_semantics() -> None:
    body = json.dumps(ALICE)
    assert similarity(body, body) == 1.0
    assert similarity("", "") == 1.0
    assert similarity("  \n", " ") == 1.0  # whitespace only
    assert similarity("", body) == 0.0
    assert similarity(body, "") == 0.0
    assert similarity("a b c", "a  b\nc") == 1.0  # whitespace-insensitive
    assert similarity(body, json.dumps({"error": "forbidden"})) < 0.5
    changed = json.dumps({**ALICE, "role": "admin"})
    assert 0.9 < similarity(body, changed) < 1.0
    assert similarity(body, changed) == similarity(changed, body)
    assert body_similarity(body, changed) == similarity(body, changed)
    assert similarity("ab", "ab ") == 1.0
    assert similarity("a", "b") == 0.0  # shorter than one shingle


@pytest.mark.parametrize(
    ("a", "b"),
    [(ALICE, BOB), (ALICE_FULL, BOB_FULL)],
)
def test_another_users_record_is_not_the_same_object(
    a: dict[str, object], b: dict[str, object]
) -> None:
    """Two records of the same shape stay below every "same object" threshold.

    (A token-count comparison scored the full pair 0.92: above BOLA's 0.9.)
    """
    assert similarity(json.dumps(a), json.dumps(b)) < 0.85


def test_volatile_fields_keep_the_same_object_above_the_thresholds() -> None:
    body = json.dumps(ALICE_FULL)
    later = json.dumps({**ALICE_FULL, "created_at": "2026-01-01T10:00:01Z"})
    assert similarity(body, later) >= 0.95  # differential SAME_RATIO
    listing = json.dumps([ALICE, BOB])
    grown = json.dumps([ALICE, BOB, {**BOB, "id": 4, "username": "carol"}])
    assert 0.5 < similarity(listing, grown) < 0.9


@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("ab" * (SIZE // 2), "ba" * (SIZE // 2)),
        ("a b " * (SIZE // 4), " b a" * (SIZE // 4) + "x"),
        ("a" * SIZE, "a" * (SIZE - 1) + "b"),
        ('{"x":1}' * (SIZE // 7), '{"x":2}' * (SIZE // 7)),
    ],
)
def test_hostile_2mib_bodies_are_compared_quickly(a: str, b: str) -> None:
    started = time.perf_counter()
    similarity(a, b)
    assert time.perf_counter() - started < LIMIT_S


@pytest.mark.parametrize(("same", "expected"), [(False, []), (True, ["auth.missing"])])
async def test_auth_missing_check_is_not_stalled_by_huge_repetitive_bodies(
    same: bool, expected: list[str]
) -> None:
    """End to end through a real check: the target answers 2 MiB repetitive bodies."""

    def handler(request: httpx.Request) -> httpx.Response:
        authed = "authorization" in request.headers
        unit = "ab" if authed or same else "cd"
        tail = "" if authed else "x"  # never byte-identical: the slow path runs
        return httpx.Response(
            200,
            text=unit * (SIZE // 2) + tail,
            headers={"content-type": "text/plain"},
        )

    endpoint = make_endpoint("GET", "/api/report", requires_auth=True)
    target = FakeTarget(
        handler=handler,
        config=make_config(
            auth={"identities": {"default": {"type": "bearer", "token": "t-not-real"}}}
        ),
    )
    started = time.perf_counter()
    findings = await run_active(
        AuthMissingCheck(),
        target=target,
        endpoint=endpoint,
        base_request=RequestSpec(method="GET", path="/api/report"),
        point=None,
        profile=profile("auth-missing"),
    )
    assert time.perf_counter() - started < 5 * LIMIT_S
    assert [f.rule_id for f in findings] == expected


async def test_auth_missing_still_detects_the_same_body_without_credentials() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return json_response([ALICE, {**ALICE, "id": 3, "username": "bob"}])

    target = FakeTarget(
        handler=handler,
        config=make_config(
            auth={"identities": {"default": {"type": "bearer", "token": "t-not-real"}}}
        ),
    )
    findings = await run_active(
        AuthMissingCheck(),
        target=target,
        endpoint=make_endpoint("GET", "/api/admin/users", requires_auth=True),
        base_request=RequestSpec(method="GET", path="/api/admin/users"),
        point=None,
        profile=profile("auth-missing"),
    )
    assert [f.rule_id for f in findings] == ["auth.missing"]


async def test_bola_does_not_mistake_the_callers_own_record_for_the_owners() -> None:
    """``/api/users/{id}`` that ignores the id and serves the caller's own record.

    user_b receives *its own* record of the same shape: authorization holds,
    so no BOLA finding (the comparison must tell two users' records apart).
    """
    records = {"alice-token": ALICE_FULL, "bob-token": BOB_FULL}

    def handler(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        if request.url.path == "/api/me" or request.url.path.startswith("/api/users/"):
            record = records.get(token)
            if record is None:
                return json_response({"error": "unauthorized"}, 401)
            return json_response(record)
        return json_response({"error": "not found"}, 404)

    identities = {
        "default": {"type": "bearer", "token": "alice-token"},
        "user_b": {"type": "bearer", "token": "bob-token"},
    }
    endpoint = make_endpoint(
        "GET",
        "/api/users/{user_id}",
        requires_auth=True,
        parameters=[
            Parameter(name="user_id", location=ParamLocation.PATH, required=True)
        ],
    )
    spec = RequestSpec(method="GET", path="/api/users/{user_id}")
    spec.path_params = {"user_id": "2"}
    me = make_endpoint("GET", "/api/me", requires_auth=True)
    target = FakeTarget(
        handler=handler, config=make_config(auth={"identities": identities})
    )
    findings = await run_active(
        BolaCheck(),
        target=target,
        endpoint=endpoint,
        base_request=spec,
        point=InjectionPoint(location=ParamLocation.PATH, name="user_id"),
        profile=profile("bola"),
        surface=ApiSurface(endpoints=[endpoint, me]),
        identities=("default", "user_b"),
    )
    assert findings == []
