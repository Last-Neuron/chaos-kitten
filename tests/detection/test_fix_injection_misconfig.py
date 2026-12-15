"""Regression tests for the CORS severity model and the TRACE/TRACK oracle.

* a reflected origin *without* credentials grants what ``*`` grants, so both
  are info/tentative; reflection *with* credentials stays high/firm, and the
  most severe probe result wins;
* TRACE/TRACK is reported only when the server echoes the request (our unique
  header) back — not for a handler that answers every method with 200.
"""

from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest
from conftest import make_config, make_endpoint, profile

from chaos_kitten.detection.active.misconfig import CorsCheck, HttpMethodsCheck
from chaos_kitten.detection.base import ActiveCheck, CheckContext
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import ApiSurface

Handler = Callable[[httpx.Request], httpx.Response]
_ENDPOINT = make_endpoint("GET", "/api/me")
_BASE = RequestSpec(method="GET", path="/api/me", identity=None)


async def run_endpoint_check(
    check: ActiveCheck, handler: Handler, profile_id: str
) -> list[Finding]:
    config = make_config()
    executor = HttpExecutor(config, transport=httpx.MockTransport(handler))
    await executor.__aenter__()
    try:
        ctx = CheckContext(
            config=config, surface=ApiSurface(endpoints=[_ENDPOINT]), send=executor.send
        )
        ctx.baselines[_ENDPOINT.key] = await executor.send(_BASE)
        prof = profile(profile_id)
        case = AttackCase(
            id="case-fix-misconfig",
            profile_id=prof.id,
            check=check.id,
            endpoint_key=_ENDPOINT.key,
            injection=None,
            base_request=_BASE,
        )
        return await check.run(case, _ENDPOINT, prof, ctx)
    finally:
        await executor.aclose()


def _json(headers: dict[str, str], status: int = 200) -> httpx.Response:
    return httpx.Response(
        status,
        text=json.dumps({"user": "kit"}),
        headers={"content-type": "application/json", **headers},
    )


# ------------------------------------------------------------------------- CORS


def _cors(policy: Callable[[str], dict[str, str]]) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        origin = request.headers.get("origin")
        return _json(policy(origin) if origin else {})

    return handler


@pytest.mark.parametrize(
    ("policy", "rule", "severity", "confidence"),
    [
        (
            lambda o: {"access-control-allow-origin": o},
            "cors.reflected_origin",
            "info",
            "tentative",
        ),
        (
            lambda o: {"access-control-allow-origin": "*"},
            "cors.wildcard_origin",
            "info",
            "tentative",
        ),
        (
            lambda o: {
                "access-control-allow-origin": o,
                "access-control-allow-credentials": "true",
            },
            "cors.reflected_origin",
            "high",
            "firm",
        ),
        (
            # evil origin reflected without credentials, "null" with credentials:
            # the most severe probe result is reported.
            lambda o: (
                {"access-control-allow-origin": o}
                | ({"access-control-allow-credentials": "true"} if o == "null" else {})
            ),
            "cors.reflected_origin",
            "high",
            "firm",
        ),
    ],
    ids=[
        "reflect-no-credentials",
        "wildcard",
        "reflect-credentials",
        "most-severe-wins",
    ],
)
async def test_cors_severity_reflects_impact(
    policy: Callable[[str], dict[str, str]], rule: str, severity: str, confidence: str
) -> None:
    findings = await run_endpoint_check(CorsCheck(), _cors(policy), "cors")
    assert [(f.rule_id, f.severity.value, f.confidence.value) for f in findings] == [
        (rule, severity, confidence)
    ]


async def test_cors_fixed_allow_list_is_not_reported() -> None:
    policy = _cors(
        lambda o: {
            "access-control-allow-origin": "https://app.target.test",
            "access-control-allow-credentials": "true",
        }
    )
    assert await run_endpoint_check(CorsCheck(), policy, "cors") == []


# ------------------------------------------------------------------- TRACE/TRACK


async def test_trace_not_reported_when_every_method_gets_the_normal_200() -> None:
    assert (
        await run_endpoint_check(
            HttpMethodsCheck(), lambda r: _json({}), "http-methods"
        )
        == []
    )


async def test_trace_not_reported_on_405() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method in ("TRACE", "TRACK"):
            return httpx.Response(405, headers={"allow": "GET"})
        return _json({})

    assert await run_endpoint_check(HttpMethodsCheck(), handler, "http-methods") == []


async def test_trace_reported_when_the_request_is_echoed() -> None:
    seen: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "TRACE":
            seen.update({k.lower(): v for k, v in request.headers.items()})
            echo = f"TRACE {request.url.raw_path.decode()} HTTP/1.1\r\n" + "".join(
                f"{k}: {v}\r\n" for k, v in request.headers.items()
            )
            return httpx.Response(
                200, text=echo, headers={"content-type": "message/http"}
            )
        return _json({})

    findings = await run_endpoint_check(HttpMethodsCheck(), handler, "http-methods")
    assert [(f.rule_id, f.severity.value, f.confidence.value) for f in findings] == [
        ("http_methods.trace", "low", "firm")
    ]
    canary = seen.get("x-chaos-kitten-trace", "")
    assert canary.startswith("ck") and canary in findings[0].evidence.matched[1]
