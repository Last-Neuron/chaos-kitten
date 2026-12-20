"""Shared helpers for the HTTP layer tests (no real network; virtual time)."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.http import HttpExecutor, MemoryAuditSink

TARGET = "http://api.test"

Handler = Callable[[httpx.Request], httpx.Response | Awaitable[httpx.Response]]


def deep_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def make_config(**sections: Any) -> ChaosKittenConfig:
    """A valid config for ``TARGET`` with generous limits, merged with ``sections``."""
    base: dict[str, Any] = {
        "target": {"base_url": TARGET},
        "executor": {
            "rate_limit": 1000,
            "burst": 1000,
            "max_concurrency": 50,
            "per_host_concurrency": 50,
            "retry": {"max_retries": 2, "base_backoff": 0.01, "jitter": False},
        },
        "llm": {"provider": "none"},
    }
    return ChaosKittenConfig.model_validate(deep_merge(base, sections))


class FakeClock:
    """Virtual monotonic time: ``sleep`` advances the clock instead of waiting."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        target = self.now + max(seconds, 0.0)
        await asyncio.sleep(0)
        self.now = max(self.now, target)


@dataclass
class Seen:
    """What a mock server received."""

    method: str
    url: str
    target: str  # exact request-target put on the wire
    headers: httpx.Headers
    body: bytes
    at: float = 0.0

    @property
    def path(self) -> str:
        return self.target.split("?", 1)[0]

    @property
    def query(self) -> list[tuple[str, str]]:
        """Query decoded the way a standard server would."""
        return parse_qsl(urlsplit(self.target).query, keep_blank_values=True)

    def json(self) -> Any:
        return json.loads(self.body)

    def cookies(self) -> dict[str, str]:
        header = self.headers.get("cookie", "")
        out: dict[str, str] = {}
        for part in header.split(";"):
            k, sep, v = part.strip().partition("=")
            if sep:
                out[k] = v
        return out


@dataclass
class MockServer:
    """Records requests and answers with ``handler`` (default: 200 ``ok``)."""

    handler: Handler | None = None
    clock: Callable[[], float] | None = None
    seen: list[Seen] = field(default_factory=list)

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        target = request.extensions.get("target", request.url.raw_path)
        self.seen.append(
            Seen(
                method=request.method,
                url=str(request.url),
                target=target.decode("ascii"),
                headers=request.headers,
                body=await request.aread(),
                at=self.clock() if self.clock else 0.0,
            )
        )
        if self.handler is None:
            return httpx.Response(200, text="ok")
        result = self.handler(request)
        if not isinstance(result, httpx.Response):
            result = await result
        return result

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)

    @property
    def last(self) -> Seen:
        return self.seen[-1]


@pytest.fixture
def server() -> MockServer:
    return MockServer()


@pytest.fixture
def audit() -> MemoryAuditSink:
    return MemoryAuditSink()


def executor_for(
    server: MockServer,
    config: ChaosKittenConfig | None = None,
    *,
    audit: MemoryAuditSink | None = None,
    clock: FakeClock | None = None,
) -> HttpExecutor:
    if clock is not None:
        server.clock = clock
        return HttpExecutor(
            config or make_config(),
            transport=server.transport,
            audit=audit,
            clock=clock,
            sleep=clock.sleep,
        )
    return HttpExecutor(
        config or make_config(), transport=server.transport, audit=audit
    )
