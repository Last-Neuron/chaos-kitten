"""The shared response-similarity oracle (``detection.base.similarity``).

Every "same answer / same object" decision (missing auth, BOLA, JWT, the
stateful phase and the boolean SQL/NoSQL differential) goes through one
linear-time comparison. ``difflib.SequenceMatcher`` used to sit behind most of
them and needed ~30 s on a 2 MiB repetitive body chosen by the target.
"""

from __future__ import annotations

import json
import time

import httpx
import pytest
from conftest import FakeTarget, json_response, make_config, make_endpoint, profile, run_active

from chaos_kitten.detection.active.access_control import AuthMissingCheck
from chaos_kitten.detection.active.differential import body_similarity
from chaos_kitten.detection.base import similarity
from chaos_kitten.models.http import RequestSpec

SIZE = 2 * 1024 * 1024
#: Generous: the old quadratic comparison needed tens of seconds here.
LIMIT_S = 1.0

ALICE = {"id": 2, "username": "alice", "email": "alice@example.com", "role": "user"}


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


async def test_auth_missing_check_is_not_stalled_by_huge_repetitive_bodies() -> None:
    """End to end through a real check: the target answers 2 MiB of 'ab'/'ba'."""

    def handler(request: httpx.Request) -> httpx.Response:
        authed = "authorization" in request.headers
        return httpx.Response(
            200,
            text=("ab" if authed else "ba") * (SIZE // 2),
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
    # "abab…" and "baba…" are two different (huge) words: not the same answer.
    assert findings == []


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
