"""Fixtures for the server tests: an app with a fake engine, a client, a fake dashboard build."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from chaos_kitten.server import ScanManager, ServerRunStore, ServerSettings, create_app
from chaos_kitten.server.app import app_state
from chaos_kitten.server.specs import SpecFetcher
from tests.server._support import SPEC_TEXT, TARGET, FakeEngineFactory, no_llm

BASE_URL = "http://127.0.0.1:8484"
TOKEN = "test-token-0123456789"


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No developer settings may leak into the tests."""
    for name in (
        "CHAOS_KITTEN_DEV",
        "CHAOS_KITTEN_SERVER_TOKEN",
        "CHAOS_KITTEN_PORT",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "OPENAI_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CHAOS_KITTEN_HOME", str(tmp_path / "home-should-not-be-used"))


@pytest.fixture
def static_dir(tmp_path: Path) -> Path:
    """A fake dashboard build."""
    root = tmp_path / "static"
    (root / "assets").mkdir(parents=True)
    (root / "index.html").write_text(
        "<!doctype html><title>Chaos Kitten</title><div id=root></div>"
        '<script type="module" src="/assets/index-abc123.js"></script>',
        encoding="utf-8",
    )
    (root / "assets" / "index-abc123.js").write_text(
        "console.log('meow')", encoding="utf-8"
    )
    (root / "assets" / "index-abc123.css").write_text("body{}", encoding="utf-8")
    (root / "favicon.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
    (root / ".gitkeep").write_text("", encoding="utf-8")
    return root


@dataclass
class Harness:
    """A running app plus handles on its pieces."""

    app: FastAPI
    client: httpx.AsyncClient
    manager: ScanManager
    store: ServerRunStore
    engines: FakeEngineFactory
    settings: ServerSettings

    async def submit(self, **body: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {"target": TARGET, "spec_content": SPEC_TEXT}
        payload.update(body)
        response = await self.client.post("/api/v1/scans", json=payload)
        assert response.status_code == 202, response.text
        data: dict[str, Any] = response.json()
        return data

    async def wait_done(self, scan_id: str, timeout: float = 10.0) -> None:
        managed = self.manager.get(scan_id)
        if managed is not None:
            await asyncio.wait_for(managed.done.wait(), timeout)

    async def wait_started(self, index: int = 0, timeout: float = 10.0) -> None:
        async def until() -> None:
            while len(self.engines.engines) <= index:
                await asyncio.sleep(0.01)
            await self.engines.engines[index].started.wait()

        await asyncio.wait_for(until(), timeout)


HarnessFactory = Callable[..., Awaitable[Harness]]


@pytest.fixture
async def make_harness(
    tmp_path: Path, static_dir: Path
) -> AsyncIterator[HarnessFactory]:
    created: list[Harness] = []

    async def build(
        *,
        engines: FakeEngineFactory | None = None,
        fetch_transport: httpx.AsyncBaseTransport | None = None,
        manager_kwargs: dict[str, Any] | None = None,
        client_headers: dict[str, str] | None = None,
        base_url: str = BASE_URL,
        **settings_kwargs: Any,
    ) -> Harness:
        settings_kwargs.setdefault("data_dir", tmp_path / "data")
        settings_kwargs.setdefault("static_dir", static_dir)
        settings = ServerSettings(**settings_kwargs)
        engines = engines or FakeEngineFactory()
        store = ServerRunStore(settings.resolved_data_dir())
        kwargs: dict[str, Any] = {
            "max_concurrent": settings.max_concurrent_scans,
            "max_queued": settings.max_queued_scans,
            "scan_defaults": settings.scan_defaults,
            "engine_factory": engines,
            "llm_factory": no_llm,
        }
        kwargs.update(manager_kwargs or {})
        manager = ScanManager(store, **kwargs)
        fetcher = SpecFetcher(timeout=2.0, transport=fetch_transport)
        app = create_app(settings, manager=manager, fetcher=fetcher)
        app_state(app).stored_poll_interval = 0.02
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url=base_url,
            headers=client_headers or {},
            timeout=20.0,
        )
        harness = Harness(app, client, manager, store, engines, settings)
        created.append(harness)
        return harness

    yield build
    for harness in created:
        for engine in harness.engines.engines:
            if engine.script.gate is not None:
                engine.script.gate.set()
        await harness.manager.shutdown(timeout=5.0)
        await harness.client.aclose()


@pytest.fixture
async def harness(make_harness: HarnessFactory) -> Harness:
    return await make_harness()


@pytest.fixture
async def client(harness: Harness) -> httpx.AsyncClient:
    return harness.client
