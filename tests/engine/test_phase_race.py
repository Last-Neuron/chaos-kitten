"""The race phase: candidate selection, single-use probe and barrier-synchronised bursts.

The fake shop below is a real check-then-act implementation: with
``atomic=False`` it awaits between checking and consuming a coupon or voucher,
so a burst released at once by :meth:`HttpExecutor.send_burst` wins several
times — exactly the bug the phase looks for. With ``atomic=True`` the check and
the write happen without an ``await`` in between (asyncio cannot interleave).
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from typing import Any

import httpx
import pytest

from chaos_kitten.engine.phases import (
    BaselinePhase,
    DiscoveryPhase,
    load_optional_phase,
)
from chaos_kitten.engine.phases.race import (
    DEFAULT_BURST,
    SKIP_NOT_DESTRUCTIVE,
    RacePhase,
    burst_size,
    race_keyword,
)
from chaos_kitten.engine.scanner import ScanEngine
from chaos_kitten.http import MAX_BURST
from chaos_kitten.ingest import parse_openapi
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.profiles import load_profiles
from tests.engine._support import factory_for, json_response, make_config

ALICE = "tok-alice-0123456789"
BOB = "tok-bob-9876543210"
IDENTITIES: dict[str, Any] = {
    "default": {"type": "bearer", "token": ALICE},
    "user_b": {"type": "bearer", "token": BOB},
}


def _post(
    summary: str, schema: dict[str, Any] | None = None, *, status: str = "200"
) -> dict[str, Any]:
    operation: dict[str, Any] = {
        "summary": summary,
        "responses": {status: {"description": "ok"}},
    }
    if schema is not None:
        operation["requestBody"] = {
            "required": True,
            "content": {"application/json": {"schema": schema}},
        }
    return {"post": operation}


SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Shop", "version": "1.0.0"},
    "security": [{"bearer": []}],
    "paths": {
        # Shared state: each user may apply a given coupon once.
        "/cart/apply-coupon": _post(
            "Apply a coupon to the cart",
            {
                "type": "object",
                "required": ["code"],
                "properties": {"code": {"type": "string", "example": "SAVE10"}},
            },
        ),
        # Fresh state: a voucher is created, then redeemed once.
        "/vouchers": _post(
            "Issue a voucher",
            {
                "type": "object",
                "properties": {"amount": {"type": "integer", "example": 5}},
            },
            status="201",
        ),
        "/vouchers/{voucherId}/redeem": {
            "parameters": [
                {
                    "name": "voucherId",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            ],
            **_post("Redeem a voucher"),
        },
        # Repeatable: liking twice is fine (idempotent).
        "/posts/{postId}/like": {
            "parameters": [
                {
                    "name": "postId",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "integer"},
                }
            ],
            **_post("Like a post"),
        },
        # Not a candidate at all.
        "/notes": _post(
            "Write a note",
            {"type": "object", "properties": {"text": {"type": "string"}}},
        ),
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}


@dataclass
class Shop:
    """In-memory shop with optional check-then-act races."""

    atomic: bool = False
    repeat_status: int = 409  # what a second use of a coupon/voucher returns
    applied: dict[str, set[str]] = field(default_factory=dict)  # user → coupon codes
    vouchers: dict[str, bool] = field(default_factory=dict)  # id → redeemed
    redemptions: int = 0
    requests: list[httpx.Request] = field(default_factory=list)

    def count(self, path_part: str) -> int:
        return sum(1 for r in self.requests if path_part in r.url.path)

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        user = {f"Bearer {ALICE}": "alice", f"Bearer {BOB}": "bob"}.get(
            request.headers.get("authorization", "")
        )
        if user is None:
            return json_response({"error": "unauthorized"}, 401)
        path = request.url.path
        if request.method != "POST":
            return json_response({"error": "method not allowed"}, 405)
        if path == "/cart/apply-coupon":
            try:
                code = str(json.loads(request.content or b"{}").get("code", ""))
            except (ValueError, AttributeError):
                return json_response({"error": "bad request"}, 400)
            return await self._apply(user, code)
        if path == "/vouchers":
            voucher = f"v-{len(self.vouchers) + 1}"
            self.vouchers[voucher] = False
            return json_response({"data": {"id": voucher, "amount": 5}}, 201)
        if path.startswith("/vouchers/") and path.endswith("/redeem"):
            return await self._redeem(path.split("/")[2])
        if path.startswith("/posts/") and path.endswith("/like"):
            return json_response({"liked": True})
        if path == "/notes":
            return json_response({"ok": True}, 201)
        return json_response({"error": "not found"}, 404)

    async def _apply(self, user: str, code: str) -> httpx.Response:
        used = self.applied.setdefault(user, set())
        if code in used:
            return json_response(
                {"error": "coupon already applied"}, self.repeat_status
            )
        if not self.atomic:
            await asyncio.sleep(
                0.02
            )  # e.g. a database round trip between check and write
        used.add(code)
        return json_response({"discount": 10})

    async def _redeem(self, voucher: str) -> httpx.Response:
        if voucher not in self.vouchers:
            return json_response({"error": "no such voucher"}, 404)
        if self.vouchers[voucher]:
            return json_response(
                {"error": "voucher already redeemed"}, self.repeat_status
            )
        if not self.atomic:
            await asyncio.sleep(0.02)
        self.vouchers[voucher] = True
        self.redemptions += 1
        return json_response({"credited": 5})


async def _scan(
    api: Shop,
    *,
    destructive: bool = True,
    identities: dict[str, Any] | None = None,
    paths: list[str] | None = None,
    max_requests: int | None = None,
) -> ScanResult:
    spec = (
        SPEC
        if paths is None
        else {**SPEC, "paths": {p: SPEC["paths"][p] for p in paths}}
    )
    safety: dict[str, Any] = {"destructive_mode": destructive}
    if max_requests is not None:
        safety["max_requests"] = max_requests
    config = make_config(
        scan={"race": True},
        auth={"identities": IDENTITIES if identities is None else identities},
        safety=safety,
    )
    engine = ScanEngine(
        config,
        executor_factory=factory_for(api),
        surface=parse_openapi(spec),
        profiles=load_profiles(include=["race"]),
        phases=[DiscoveryPhase(), BaselinePhase(), RacePhase()],
        persist=False,
    )
    return await engine.run()


def _findings(result: ScanResult) -> list[Finding]:
    return [f for f in result.findings if f.rule_id == "race.condition"]


def _notes(result: ScanResult, key: str) -> list[str]:
    return next(c.notes for c in result.coverage if c.key == key)


# ------------------------------------------------------------------ registry


def test_race_phase_is_registered_and_gated_by_config() -> None:
    phase = load_optional_phase("race")
    assert isinstance(phase, RacePhase)
    assert phase.enabled(make_config(scan={"race": True}))
    assert not phase.enabled(make_config())


# ------------------------------------------------------------------ true positives


async def test_racy_coupon_is_detected_with_a_second_identity() -> None:
    api = Shop()
    result = await _scan(api, paths=["/cart/apply-coupon"])
    findings = _findings(result)
    assert len(findings) == 1
    finding = findings[0]
    assert (finding.method, finding.path) == ("POST", "/cart/apply-coupon")
    assert finding.severity == Severity.HIGH and finding.confidence == Confidence.FIRM
    assert finding.profile_id == "race" and "CWE-362" in finding.cwe
    # Reference: the first use (the baseline request); then the refused
    # sequential repeat and two of the concurrent successes.
    assert (
        finding.evidence.baseline is not None
        and finding.evidence.baseline.status == 200
    )
    assert [e.status for e in finding.evidence.exchanges] == [409, 200, 200]
    assert any(
        f"{DEFAULT_BURST} of {DEFAULT_BURST} concurrent" in m
        for m in finding.evidence.matched
    )
    # The burst went out as bob, whose coupon state was still fresh.
    bursts = [
        r for r in api.requests if r.headers.get("authorization") == f"Bearer {BOB}"
    ]
    assert len(bursts) == DEFAULT_BURST
    assert any(
        "concurrent requests succeeded (race condition)" in n
        for n in _notes(result, "POST /cart/apply-coupon")
    )
    assert result.status == ScanStatus.COMPLETED


async def test_racy_voucher_is_detected_on_a_fresh_resource() -> None:
    api = Shop()
    result = await _scan(
        api,
        identities={"default": IDENTITIES["default"]},
        paths=["/vouchers", "/vouchers/{voucherId}/redeem"],
    )
    findings = _findings(result)
    assert [(f.method, f.path) for f in findings] == [
        ("POST", "/vouchers/{voucherId}/redeem")
    ]
    # Probe voucher redeemed once sequentially; burst voucher redeemed several times.
    assert api.redemptions >= 1 + 2
    assert "fresh resource 'v-" in findings[0].description
    assert findings[0].evidence.baseline is not None  # the sequential first use
    assert findings[0].evidence.baseline.status == 200
    # The create endpoint matches a keyword too, but creating twice is not single-use.
    assert any("not single-use" in n for n in _notes(result, "POST /vouchers"))


# ------------------------------------------------------------------ false positives


async def test_atomic_implementation_is_not_reported() -> None:
    api = Shop(atomic=True)
    result = await _scan(api)
    assert _findings(result) == []
    assert any(
        "1/10 concurrent requests succeeded" in n
        for n in _notes(result, "POST /cart/apply-coupon")
    )
    assert any(
        "1/10 concurrent requests succeeded" in n
        for n in _notes(result, "POST /vouchers/{voucherId}/redeem")
    )
    assert api.redemptions == 2  # probe voucher + burst voucher, once each


async def test_repeatable_actions_get_no_burst() -> None:
    api = Shop()
    result = await _scan(api, paths=["/posts/{postId}/like"])
    assert _findings(result) == []
    assert api.count("/like") == 2  # baseline + sequential repeat, no burst
    assert any(
        "not single-use" in n for n in _notes(result, "POST /posts/{postId}/like")
    )


@pytest.mark.parametrize("status", [429, 500])
async def test_inconclusive_repeat_gets_no_burst(status: int) -> None:
    api = Shop(repeat_status=status)
    result = await _scan(api, paths=["/cart/apply-coupon"])
    assert _findings(result) == []
    assert api.count("/apply-coupon") == 2
    assert any("inconclusive" in n for n in _notes(result, "POST /cart/apply-coupon"))


async def test_safe_mode_sends_no_race_traffic_and_says_why() -> None:
    api = Shop()
    result = await _scan(api, destructive=False)
    assert _findings(result) == []
    # Only the baseline phase talked to the candidates: one request each.
    assert api.count("/apply-coupon") == 1
    assert api.count("/redeem") == 1
    for key in (
        "POST /cart/apply-coupon",
        "POST /vouchers/{voucherId}/redeem",
        "POST /posts/{postId}/like",
    ):
        assert SKIP_NOT_DESTRUCTIVE in _notes(result, key)
    assert _notes(result, "POST /notes") == []


async def test_non_candidates_are_left_alone() -> None:
    api = Shop()
    result = await _scan(api, paths=["/notes"])
    assert _findings(result) == []
    assert api.count("/notes") == 1


async def test_budget_too_small_for_a_burst_sends_nothing() -> None:
    api = Shop()
    result = await _scan(api, paths=["/cart/apply-coupon"], max_requests=6)
    assert _findings(result) == []
    assert api.count("/apply-coupon") <= 2  # the burst is all-or-nothing
    assert result.status == ScanStatus.INCOMPLETE


# ------------------------------------------------------------------ unit helpers


@pytest.mark.parametrize(
    ("method", "path", "summary", "expected"),
    [
        ("POST", "/coupons/{id}/redeem", None, "coupons"),
        ("POST", "/v1/wallet/transfer", None, "transfer"),
        ("PUT", "/polls/{id}/votes", None, "votes"),
        ("PATCH", "/invitations/{token}", None, "invitations"),
        ("POST", "/orders", "Checkout the cart", "checkout"),
        ("POST", "/applications", None, None),  # "applications" is not "apply"
        ("GET", "/coupons/{id}/redeem", None, None),  # reads are never candidates
        ("DELETE", "/votes/{id}", None, None),
        ("POST", "/{redeem}", None, None),  # templates are not words
    ],
)
def test_race_keyword(
    method: str, path: str, summary: str | None, expected: str | None
) -> None:
    assert race_keyword(Endpoint(method=method, path=path, summary=summary)) == expected


def test_burst_size_is_clamped() -> None:
    def profile(burst: Any) -> AttackProfile:
        base = load_profiles(include=["race"])[0]
        return base.model_copy(update={"options": {**base.options, "burst": burst}})

    assert burst_size(None) == DEFAULT_BURST
    assert burst_size(profile(25)) == 25
    assert burst_size(profile(1)) == 2
    assert burst_size(profile(10_000)) == MAX_BURST
    assert burst_size(profile("lots")) == DEFAULT_BURST
