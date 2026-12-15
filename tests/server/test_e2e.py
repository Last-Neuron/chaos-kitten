"""End to end: the real ScanEngine behind the API, against an in-process fake target."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from tests.server._support import (
    SPEC_TEXT,
    TARGET,
    FakeTarget,
    executor_factory_for,
    parse_sse,
)
from tests.server.conftest import HarnessFactory


async def test_real_scan_through_the_api(make_harness: HarnessFactory) -> None:
    target = FakeTarget()
    harness = await make_harness(
        manager_kwargs={
            "engine_factory": None,
            "executor_factory": executor_factory_for(target),
        }
    )
    body: dict[str, Any] = {
        "name": "e2e",
        "target": TARGET,
        "spec_content": SPEC_TEXT,
        "profiles": ["sqli"],
        "intensity": "low",
        "executor": {
            "rate_limit": 1000,
            "max_concurrency": 4,
            "retry": {"max_retries": 0},
        },
        "llm": {"provider": "none"},
    }
    created = await harness.client.post("/api/v1/scans", json=body)
    assert created.status_code == 202, created.text
    scan_id = created.json()["id"]

    # Follow the live event stream until the scan finishes.
    events = await asyncio.wait_for(
        harness.client.get(f"/api/v1/scans/{scan_id}/events"), timeout=120
    )
    messages = parse_sse(events.text)
    kinds = [m.event for m in messages]
    assert kinds[0] == "scan.started"
    assert kinds[-1] == "scan.finished"
    assert [int(m.id or 0) for m in messages] == sorted(
        int(m.id or 0) for m in messages
    )
    finished = messages[-1].json()["data"]
    assert finished["status"] == "completed", finished

    result = (await harness.client.get(f"/api/v1/scans/{scan_id}")).json()
    assert result["status"] == "completed", result.get("errors")
    assert result["name"] == "e2e"
    assert result["api_title"] == "Kitten Test API"
    sqli = [f for f in result["findings"] if f["category"] == "injection"]
    assert sqli, [f["rule_id"] for f in result["findings"]]
    assert any("/items" in f["endpoint"] for f in sqli)
    assert target.requests  # the engine really talked to the fake target
    assert all(r.url.host == "api.test" for r in target.requests)

    findings = await harness.client.get(
        f"/api/v1/scans/{scan_id}/findings", params={"category": "injection"}
    )
    assert findings.json()["total"] == len(sqli)

    listing = (await harness.client.get("/api/v1/scans", params={"q": "e2e"})).json()
    assert [s["id"] for s in listing["items"]] == [scan_id]
    assert listing["items"][0]["stats"]["findings"] >= 1

    for fmt in ("html", "json", "sarif", "markdown", "junit"):
        report = await harness.client.get(
            f"/api/v1/scans/{scan_id}/report", params={"format": fmt}
        )
        assert report.status_code == 200, (fmt, report.text[:300])
    sarif = json.loads(
        (
            await harness.client.get(
                f"/api/v1/scans/{scan_id}/report", params={"format": "sarif"}
            )
        ).content
    )
    assert sarif["runs"][0]["results"]

    replay = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", params={"after": 0}
    )
    assert [m.id for m in parse_sse(replay.text)] == [m.id for m in messages]

    deleted = await harness.client.delete(f"/api/v1/scans/{scan_id}")
    assert deleted.status_code == 204
    assert (await harness.client.get(f"/api/v1/scans/{scan_id}")).status_code == 404


async def test_real_scan_can_be_cancelled(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()

    async def slow_target(request: Any) -> Any:
        await gate.wait()
        return await FakeTarget()(request)

    harness = await make_harness(
        manager_kwargs={
            "engine_factory": None,
            "executor_factory": executor_factory_for(slow_target),
        }
    )
    created = await harness.client.post(
        "/api/v1/scans",
        json={
            "target": TARGET,
            "spec_content": SPEC_TEXT,
            "profiles": ["sqli"],
            "intensity": "low",
            "llm": {"provider": "none"},
        },
    )
    scan_id = created.json()["id"]
    managed = harness.manager.get(scan_id)
    assert managed is not None
    for _ in range(500):
        if managed.engine is not None:
            break
        await asyncio.sleep(0.01)
    cancel = await harness.client.post(f"/api/v1/scans/{scan_id}/cancel")
    assert cancel.status_code == 202
    gate.set()
    await asyncio.wait_for(managed.done.wait(), 60)
    result = (await harness.client.get(f"/api/v1/scans/{scan_id}")).json()
    assert result["status"] == "cancelled"
    events = await harness.client.get(f"/api/v1/scans/{scan_id}/events")
    assert parse_sse(events.text)[-1].event == "scan.finished"
