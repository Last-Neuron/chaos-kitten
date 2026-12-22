"""Local test fixtures for the detection suite.

Checks are exercised end-to-end through the *real* :class:`HttpExecutor` so the
request encoding (JSON bodies, query strings, path params, headers) is exactly
what a target would receive. A :class:`FakeTarget` routes each request to a
canned or behavioural :class:`httpx.Response` via ``httpx.MockTransport`` — no
sockets, deterministic, fast. ``tests/conftest.py`` (legacy) is not used by
these helpers.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs

import httpx

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import ActiveCheck, CheckContext, PassiveCheck
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import UntestedCheck
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.profiles import load_profiles

TARGET = "http://target.test"

Handler = Callable[[httpx.Request], httpx.Response]


def make_config(**over: Any) -> ChaosKittenConfig:
    base: dict[str, Any] = {
        "target": {"base_url": TARGET},
        "executor": {
            "rate_limit": 1000,
            "burst": 1000,
            "max_concurrency": 50,
            "per_host_concurrency": 50,
            "retry": {"max_retries": 0, "base_backoff": 0.0, "jitter": False},
        },
        "safety": {"allowed_domains": ["target.test"]},
        "llm": {"provider": "none"},
    }
    _merge(base, over)
    return ChaosKittenConfig.model_validate(base)


def _merge(base: dict[str, Any], over: dict[str, Any]) -> None:
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def profile(profile_id: str) -> AttackProfile:
    """Load one built-in profile by id (any ``default_enabled`` value)."""
    for prof in load_profiles(include=[profile_id]):
        if prof.id == profile_id:
            return prof
    raise LookupError(profile_id)


def json_response(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    body = payload if isinstance(payload, str) else json.dumps(payload)
    return httpx.Response(
        status, text=body, headers={"content-type": "application/json", **headers}
    )


def text_response(
    body: str, status: int = 200, content_type: str = "text/plain", **headers: str
) -> httpx.Response:
    return httpx.Response(
        status, text=body, headers={"content-type": content_type, **headers}
    )


def html_response(body: str, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        text=body,
        headers={"content-type": "text/html; charset=utf-8", **headers},
    )


def request_body_json(request: httpx.Request) -> Any:
    try:
        return json.loads(request.content.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def query_value(request: httpx.Request, name: str) -> str | None:
    values = parse_qs(request.url.query.decode("ascii"))
    got = values.get(name)
    return got[0] if got else None


@dataclass
class FakeTarget:
    """A programmable mock server reachable through the real HttpExecutor."""

    handler: Handler
    config: ChaosKittenConfig = field(default_factory=make_config)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)


async def _make_ctx(
    target: FakeTarget,
    *,
    endpoint: Endpoint,
    base_request: RequestSpec,
    surface: ApiSurface | None,
    identities: Sequence[str],
    intensity: str,
    notes: list[str] | None = None,
    untested: list[UntestedCheck] | None = None,
) -> tuple[CheckContext, HttpExecutor]:
    executor = HttpExecutor(target.config, transport=target.transport())
    await executor.__aenter__()
    ctx = CheckContext(
        config=target.config,
        surface=surface or ApiSurface(endpoints=[endpoint]),
        send=executor.send,
        intensity=intensity,  # type: ignore[arg-type]
        identities=tuple(identities),
        send_burst=executor.send_burst,
        note_hook=notes.append if notes is not None else None,
        untested_hook=untested.append if untested is not None else None,
    )
    ctx.baselines[endpoint.key] = await executor.send(base_request)
    return ctx, executor


async def run_active(
    check: ActiveCheck,
    *,
    target: FakeTarget,
    endpoint: Endpoint,
    base_request: RequestSpec,
    point: InjectionPoint | None,
    profile: AttackProfile,
    surface: ApiSurface | None = None,
    identities: Sequence[str] = ("default",),
    intensity: str = "medium",
    notes: list[str] | None = None,
    untested: list[UntestedCheck] | None = None,
) -> list[Finding]:
    """Run one active check against ``target`` and return its findings.

    ``notes`` collects the coverage notes the check records (``ctx.note``) and
    ``untested`` what it gave no answer for (``ctx.untested``).
    """
    ctx, executor = await _make_ctx(
        target,
        endpoint=endpoint,
        base_request=base_request,
        surface=surface,
        identities=identities,
        intensity=intensity,
        notes=notes,
        untested=untested,
    )
    try:
        case = AttackCase(
            id="case-test",
            profile_id=profile.id,
            check=check.id,
            endpoint_key=endpoint.key,
            injection=point,
            base_request=base_request,
        )
        return await check.run(case, endpoint, profile, ctx)
    finally:
        await executor.aclose()


async def send_one(target: FakeTarget, spec: RequestSpec) -> Exchange:
    """Send a single request through the real executor and return the Exchange."""
    executor = HttpExecutor(target.config, transport=target.transport())
    await executor.__aenter__()
    try:
        return await executor.send(spec)
    finally:
        await executor.aclose()


async def run_passive(
    check: PassiveCheck,
    *,
    target: FakeTarget,
    spec: RequestSpec,
) -> list[Finding]:
    """Send ``spec`` through the executor and run a passive check on the exchange."""
    executor = HttpExecutor(target.config, transport=target.transport())
    await executor.__aenter__()
    try:
        exchange: Exchange = await executor.send(spec)
        surface = ApiSurface()
        ctx = CheckContext(config=target.config, surface=surface, send=executor.send)
        return check.inspect(exchange, ctx)
    finally:
        await executor.aclose()


def point(location: str, name: str, json_type: str = "string") -> InjectionPoint:
    from chaos_kitten.models.common import ParamLocation

    return InjectionPoint(
        location=ParamLocation(location), name=name, json_type=json_type
    )


def make_endpoint(
    method: str,
    path: str,
    *,
    requires_auth: bool = False,
    parameters: list[Any] | None = None,
    request_body: Any = None,
    security: list[list[str]] | None = None,
) -> Endpoint:
    """Build an :class:`Endpoint`; ``requires_auth=True`` declares bearer security."""
    if security is None and requires_auth:
        security = [["bearerAuth"]]
    return Endpoint(
        method=method,
        path=path,
        parameters=parameters or [],
        request_body=request_body,
        security=security,
    )


Sender = Callable[[RequestSpec], Awaitable[Exchange]]
