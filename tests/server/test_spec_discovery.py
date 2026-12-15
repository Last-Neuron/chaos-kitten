"""``POST /api/v1/specs/preview`` with only ``base_url``: discovering the spec.

A scan submitted without a spec probes the target's well-known spec locations
(``/openapi.json``, ``/openapi.yaml`` …); the preview does the same, so the
dashboard's "auto-discover" mode can show what the scan will find.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from chaos_kitten.engine.phases.discovery import candidate_spec_urls
from chaos_kitten.exceptions import SpecError
from chaos_kitten.server.specs import SpecFetcher, discover_spec
from tests.server._support import OPENAPI_SPEC, SPEC_TEXT
from tests.server.conftest import Harness, HarnessFactory

TARGET = "https://api.test"

EMPTY_SPEC = (
    '{"openapi": "3.0.3", "info": {"title": "Empty", "version": "1"}, "paths": {}}'
)


class Recorder:
    """An ``httpx.MockTransport`` handler that records the requested URLs."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.urls: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        return self.handler(request)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def _spec_at(
    *paths: str, body: str = SPEC_TEXT
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path in paths:
            return httpx.Response(200, text=body)
        return httpx.Response(404, text="not here")

    return handler


async def _preview(harness: Harness, **body: Any) -> httpx.Response:
    return await harness.client.post("/api/v1/specs/preview", json=body)


async def test_base_url_only_discovers_the_spec(make_harness: HarnessFactory) -> None:
    recorder = Recorder(_spec_at("/openapi.yaml"))
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, base_url=TARGET)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["title"] == OPENAPI_SPEC["info"]["title"]
    assert data["source"] == f"{TARGET}/openapi.yaml"
    assert data["endpoints"]
    # The same candidates, in the same order, as the scan engine's discovery.
    assert recorder.urls == [f"{TARGET}/openapi.json", f"{TARGET}/openapi.yaml"]


async def test_discovery_below_a_base_path_falls_back_to_the_origin(
    make_harness: HarnessFactory,
) -> None:
    recorder = Recorder(_spec_at("/swagger.json"))
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, base_url=f"{TARGET}/v2")
    assert response.status_code == 200, response.text
    assert response.json()["source"] == f"{TARGET}/swagger.json"
    assert recorder.urls == candidate_spec_urls(f"{TARGET}/v2")[: len(recorder.urls)]
    assert recorder.urls[-1] == f"{TARGET}/swagger.json"


async def test_specs_without_endpoints_are_skipped(
    make_harness: HarnessFactory,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, text=EMPTY_SPEC)
        if request.url.path == "/swagger.json":
            return httpx.Response(200, text=SPEC_TEXT)
        return httpx.Response(404)

    harness = await make_harness(fetch_transport=httpx.MockTransport(handler))
    response = await _preview(harness, base_url=TARGET)
    assert response.status_code == 200, response.text
    assert response.json()["source"] == f"{TARGET}/swagger.json"


async def test_nothing_found_is_a_422_on_base_url(make_harness: HarnessFactory) -> None:
    recorder = Recorder(lambda _r: httpx.Response(404))
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, base_url=TARGET)
    assert response.status_code == 422, response.text
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"][0]["loc"] == ["body", "base_url"]
    assert "no API specification found" in error["message"]
    assert "/openapi.json" in error["message"]
    assert recorder.urls == candidate_spec_urls(TARGET)


async def test_html_pages_are_not_mistaken_for_a_spec(
    make_harness: HarnessFactory,
) -> None:
    """A catch-all SPA answering 200 with HTML on every path is not a spec."""
    page = "<!doctype html><html><body>app</body></html>"
    harness = await make_harness(
        fetch_transport=httpx.MockTransport(lambda _r: httpx.Response(200, text=page))
    )
    response = await _preview(harness, base_url=TARGET)
    assert response.status_code == 422, response.text


@pytest.mark.parametrize(
    "base_url",
    ["http://169.254.169.254", "http://metadata.google.internal", "ftp://api.test"],
)
async def test_refused_targets_never_hit_the_network(
    make_harness: HarnessFactory, base_url: str
) -> None:
    recorder = Recorder(_spec_at("/openapi.json"))
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, base_url=base_url)
    assert response.status_code == 422, response.text
    assert recorder.urls == []


async def test_explicit_inputs_win_over_discovery(make_harness: HarnessFactory) -> None:
    recorder = Recorder(_spec_at("/openapi.json", "/spec.json"))
    harness = await make_harness(fetch_transport=recorder.transport)
    inline = await _preview(harness, spec_content=SPEC_TEXT, base_url=TARGET)
    assert inline.status_code == 200 and inline.json()["source"] is None
    assert recorder.urls == []
    by_url = await _preview(harness, spec_url=f"{TARGET}/spec.json", base_url=TARGET)
    assert (
        by_url.status_code == 200 and by_url.json()["source"] == f"{TARGET}/spec.json"
    )
    assert recorder.urls == [f"{TARGET}/spec.json"]


async def test_discovery_has_an_overall_deadline() -> None:
    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(10)
        return httpx.Response(404)  # pragma: no cover - cancelled first

    fetcher = SpecFetcher(timeout=5.0, transport=httpx.MockTransport(hang))
    with pytest.raises(SpecError, match="took longer than"):
        await discover_spec(TARGET, fetcher=fetcher, deadline=0.2)


async def test_unreachable_target_reports_every_tried_location() -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    fetcher = SpecFetcher(timeout=1.0, transport=httpx.MockTransport(refuse))
    with pytest.raises(SpecError) as info:
        await discover_spec(TARGET, fetcher=fetcher)
    assert "no API specification found" in info.value.message
    assert info.value.hint and "spec URL" in info.value.hint
