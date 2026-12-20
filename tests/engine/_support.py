"""Shared helpers for the engine tests: a configurable fake API behind httpx.MockTransport.

No sockets: every request goes through the real :class:`HttpExecutor` into
:class:`FakeApi`, which serves a small OpenAPI document and a handful of
behaviours (an SQL-injectable search, a secured endpoint, slow responses …).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.scanner import ExecutorFactory
from chaos_kitten.http import HttpExecutor

TARGET = "http://api.test"
TOKEN = "tok-default-0123456789"

SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Kitten Test API", "version": "1.0.0"},
    "paths": {
        "/health": {
            "get": {"summary": "Liveness", "responses": {"200": {"description": "ok"}}}
        },
        "/items": {
            "get": {
                "summary": "Search items",
                "parameters": [
                    {
                        "name": "q",
                        "in": "query",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/items/{item_id}": {
            "delete": {
                "summary": "Delete an item",
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"204": {"description": "deleted"}},
            }
        },
        "/me": {
            "get": {
                "summary": "Current user",
                "security": [{"bearer": []}],
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}

SQL_ERROR = 'sqlite3.OperationalError: unrecognized token: "\'" near line 1'


def make_config(**over: Any) -> ChaosKittenConfig:
    """A fast, offline configuration for ``TARGET`` (``over`` is deep-merged)."""
    base: dict[str, Any] = {
        "target": {"base_url": TARGET},
        "executor": {
            "rate_limit": 1000,
            "burst": 1000,
            "max_concurrency": 8,
            "per_host_concurrency": 8,
            "timeout": {"connect": 2, "read": 5, "total": 5},
            "retry": {"max_retries": 0, "base_backoff": 0.0, "jitter": False},
        },
        "safety": {"allowed_domains": ["api.test"]},
        "scan": {"intensity": "low"},
        "llm": {"provider": "none"},
        "reporting": {"min_confidence": "tentative"},
    }
    _merge(base, over)
    return ChaosKittenConfig.model_validate(base)


def _merge(base: dict[str, Any], over: dict[str, Any]) -> None:
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def write_spec(directory: Path, spec: dict[str, Any] | None = None) -> str:
    path = directory / "openapi.json"
    path.write_text(json.dumps(spec or SPEC), encoding="utf-8")
    return str(path)


def json_response(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        text=json.dumps(payload),
        headers={"content-type": "application/json", **headers},
    )


Hook = Callable[[httpx.Request], Awaitable[httpx.Response | None]]


class FakeApi:
    """A tiny target API.

    Attributes:
        requests: every request received, in order.
        serve_spec_at: path that serves :data:`SPEC` (``None`` = nowhere).
        sqli: whether ``GET /items?q=`` leaks an SQL error on a quote.
        delay: seconds every response is delayed (to test cancellation).
        hook: optional async override (return a response to short-circuit).
    """

    def __init__(
        self,
        *,
        spec: dict[str, Any] | None = None,
        serve_spec_at: str | None = None,
        sqli: bool = True,
        delay: float = 0.0,
        hook: Hook | None = None,
        token: str = TOKEN,
    ) -> None:
        self.spec = spec or SPEC
        self.serve_spec_at = serve_spec_at
        self.sqli = sqli
        self.delay = delay
        self.hook = hook
        self.token = token
        self.requests: list[httpx.Request] = []

    def paths(self) -> list[str]:
        return [r.url.path for r in self.requests]

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.hook is not None:
            response = await self.hook(request)
            if response is not None:
                return response
        path = request.url.path
        if self.serve_spec_at is not None and path == self.serve_spec_at:
            return json_response(self.spec)
        if path == "/health":
            return json_response({"status": "ok"})
        if path == "/items" and request.method == "GET":
            q = request.url.params.get("q", "")
            if self.sqli and "'" in q:
                return httpx.Response(
                    500, text=SQL_ERROR, headers={"content-type": "text/plain"}
                )
            return json_response(
                {"items": [{"id": 1, "name": "yarn"}], "q_len": len(q)}
            )
        if path == "/me":
            if request.headers.get("authorization") != f"Bearer {self.token}":
                return json_response({"error": "unauthorized"}, 401)
            return json_response({"id": 1, "username": "alice"})
        return json_response({"error": "not found"}, 404)


def factory_for(
    api: Callable[[httpx.Request], Awaitable[httpx.Response]],
) -> ExecutorFactory:
    """An executor factory routing every request to ``api``."""

    def build(config: ChaosKittenConfig, **kwargs: Any) -> HttpExecutor:
        return HttpExecutor(config, transport=httpx.MockTransport(api), **kwargs)

    return build
