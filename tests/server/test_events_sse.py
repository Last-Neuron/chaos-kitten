"""The Server-Sent Events stream: replay, cursors, live following, heartbeats."""

from __future__ import annotations

import asyncio
import json
import socket
from datetime import datetime, timezone
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.store import OWNER_FILE, RunStore
from chaos_kitten.models.scan import EventType, ScanEvent, ScanResult, ScanStatus
from chaos_kitten.server.sse import (
    HEARTBEAT,
    PREAMBLE,
    format_event,
    live_stream,
    parse_last_event_id,
    stored_snapshot,
    stored_stream,
)
from tests.server._support import TARGET, FakeEngineFactory, Script, parse_sse
from tests.server.conftest import TOKEN, Harness, HarnessFactory

ALL_TYPES = [
    "scan.started",
    "phase.started",
    "phase.progress",
    "phase.progress",
    "finding",
    "finding",
    "finding",
    "scan.finished",
]


async def _finished(harness: Harness) -> str:
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    scan_id: str = summary["id"]
    return scan_id


def _event(scan_id: str, seq: int, kind: EventType, **data: Any) -> ScanEvent:
    return ScanEvent(
        seq=seq, scan_id=scan_id, type=kind, ts=datetime.now(timezone.utc), data=data
    )


def _config() -> ChaosKittenConfig:
    return ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}})


async def _collect(agen: Any) -> list[str]:
    return [chunk async for chunk in agen]


# ------------------------------------------------------------------- replay


async def test_replay_of_a_finished_scan(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(f"/api/v1/scans/{scan_id}/events")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "no-cache" in response.headers["cache-control"]
    assert response.headers["x-accel-buffering"] == "no"
    assert response.text.startswith(PREAMBLE)
    assert "retry: 3000" in response.text
    messages = parse_sse(response.text)
    assert [m.event for m in messages] == ALL_TYPES
    assert [m.id for m in messages] == [str(i) for i in range(1, 9)]
    first = messages[0].json()
    assert first["seq"] == 1 and first["scan_id"] == scan_id
    assert first["type"] == "scan.started" and "ts" in first
    assert messages[-1].json()["data"]["status"] == "completed"


async def test_after_query_parameter(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", params={"after": 5}
    )
    assert [m.id for m in parse_sse(response.text)] == ["6", "7", "8"]


async def test_last_event_id_takes_precedence(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events",
        params={"after": 1},
        headers={"Last-Event-ID": "6"},
    )
    assert [m.id for m in parse_sse(response.text)] == ["7", "8"]


async def test_garbage_last_event_id_falls_back_to_after(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events",
        params={"after": 6},
        headers={"Last-Event-ID": "abc"},
    )
    assert [m.id for m in parse_sse(response.text)] == ["7", "8"]


async def test_exhausted_finished_stream_is_204(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", headers={"Last-Event-ID": "8"}
    )
    assert response.status_code == 204
    assert response.content == b""


@pytest.mark.parametrize("after", ["-1", "x"])
async def test_invalid_after_is_422(harness: Harness, after: str) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", params={"after": after}
    )
    assert response.status_code == 422


async def test_crashed_scan_gets_a_synthetic_finish(harness: Harness) -> None:
    store = RunStore(harness.store.root, pid_alive=lambda _pid: False)
    scan_id = "20261208-000000-crash1"
    store.create(
        scan_id,
        _config(),
        result=ScanResult(id=scan_id, target=TARGET, status=ScanStatus.RUNNING),
    )
    store.append_event(_event(scan_id, 1, "scan.started"))
    store.append_event(_event(scan_id, 2, "phase.started", phase="active"))
    owner = {"pid": 2**30, "host": socket.gethostname()}  # a dead process
    (store.path(scan_id) / OWNER_FILE).write_text(json.dumps(owner))
    response = await harness.client.get(f"/api/v1/scans/{scan_id}/events")
    messages = parse_sse(response.text)
    assert [m.event for m in messages] == [
        "scan.started",
        "phase.started",
        "scan.finished",
    ]
    final = messages[-1].json()
    assert final["seq"] == 3
    assert final["data"]["status"] == "incomplete"
    assert final["data"]["synthetic"] is True
    again = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", headers={"Last-Event-ID": "3"}
    )
    assert again.status_code == 204


async def test_unknown_scan_is_404(harness: Harness) -> None:
    response = await harness.client.get("/api/v1/scans/20261208-000000-abcdef/events")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


async def test_event_stream_accepts_the_query_token(
    make_harness: HarnessFactory,
) -> None:
    harness = await make_harness(token=TOKEN, client_headers={})
    created = await harness.client.post(
        "/api/v1/scans",
        json={"target": TARGET},
        headers={"Authorization": f"Bearer {TOKEN}"},
    )
    scan_id = created.json()["id"]
    await harness.wait_done(scan_id)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/events", params={"token": TOKEN}
    )
    assert response.status_code == 200
    assert len(parse_sse(response.text)) == 8
    refused = await harness.client.get(f"/api/v1/scans/{scan_id}/events")
    assert refused.status_code == 401


# --------------------------------------------------------------------- live


async def test_live_stream_follows_a_running_scan(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    request = asyncio.create_task(
        harness.client.get(f"/api/v1/scans/{summary['id']}/events")
    )
    await asyncio.sleep(0.1)
    assert not request.done()  # still streaming: the scan is not finished
    gate.set()
    response = await asyncio.wait_for(request, 10)
    messages = parse_sse(response.text)
    assert [m.event for m in messages] == ALL_TYPES
    assert messages[-1].json()["data"]["status"] == "completed"


async def test_live_stream_with_last_event_id(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    request = asyncio.create_task(
        harness.client.get(
            f"/api/v1/scans/{summary['id']}/events",
            params={"after": 0},
            headers={"Last-Event-ID": "5"},
        )
    )
    await asyncio.sleep(0.05)
    gate.set()
    response = await asyncio.wait_for(request, 10)
    assert [m.id for m in parse_sse(response.text)] == ["6", "7", "8"]


async def test_live_stream_sends_heartbeats(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), heartbeat_interval=0.02
    )
    summary = await harness.submit()
    await harness.wait_started()
    request = asyncio.create_task(
        harness.client.get(f"/api/v1/scans/{summary['id']}/events")
    )
    await asyncio.sleep(0.2)
    gate.set()
    response = await asyncio.wait_for(request, 10)
    assert HEARTBEAT in response.text
    assert [m.event for m in parse_sse(response.text)] == ALL_TYPES


async def test_live_stream_of_a_cancelled_queued_scan(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), max_concurrent_scans=1
    )
    await harness.submit()
    await harness.wait_started()
    queued = await harness.submit()
    request = asyncio.create_task(
        harness.client.get(f"/api/v1/scans/{queued['id']}/events")
    )
    await asyncio.sleep(0.05)
    await harness.client.post(f"/api/v1/scans/{queued['id']}/cancel")
    response = await asyncio.wait_for(request, 10)
    messages = parse_sse(response.text)
    assert [m.event for m in messages] == ["scan.finished"]
    assert messages[0].json()["data"]["status"] == "cancelled"
    gate.set()


async def test_live_stream_ends_when_the_client_disconnects(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), heartbeat_interval=0.02
    )
    summary = await harness.submit()
    await harness.wait_started()
    request = asyncio.create_task(
        harness.client.get(f"/api/v1/scans/{summary['id']}/events")
    )
    await asyncio.sleep(0.05)
    request.cancel()
    with pytest.raises(asyncio.CancelledError):
        await request
    gate.set()
    await harness.wait_done(summary["id"])  # the scan is unaffected
    assert harness.store.load_result(summary["id"]).status is ScanStatus.COMPLETED


async def test_live_stream_fills_gaps_from_the_store(tmp_path: Any) -> None:
    store = RunStore(tmp_path)
    scan_id = "20261208-000000-gap001"
    store.create(scan_id, _config())
    bus = EventBus(scan_id, history=2)
    for i in range(1, 6):
        event = await bus.emit("phase.progress", {"done": i})
        store.append_event(event)
    final = await bus.emit("scan.finished", {"status": "completed"})
    store.append_event(final)
    chunks = await _collect(live_stream(bus, store, scan_id, 1, heartbeat=1.0))
    messages = parse_sse("".join(chunks))
    assert [m.id for m in messages] == ["2", "3", "4", "5", "6"]
    assert chunks[0] == PREAMBLE


async def test_live_stream_ends_on_a_closed_bus(tmp_path: Any) -> None:
    store = RunStore(tmp_path)
    scan_id = "20261208-000000-close1"
    store.create(scan_id, _config())
    bus = EventBus(scan_id)
    await bus.emit("scan.started", {})
    bus.close()
    chunks = await asyncio.wait_for(
        _collect(live_stream(bus, store, scan_id, 0, heartbeat=0.01)), 5
    )
    assert [m.event for m in parse_sse("".join(chunks))] == ["scan.started"]


# ---------------------------------------------------- scans run elsewhere


async def test_stream_of_a_scan_run_by_another_process(harness: Harness) -> None:
    cli = RunStore(harness.store.root)  # same pid: "alive"
    scan_id = "20261208-000000-cli002"
    cli.create(
        scan_id,
        _config(),
        result=ScanResult(id=scan_id, target=TARGET, status=ScanStatus.RUNNING),
    )
    cli.append_event(_event(scan_id, 1, "scan.started"))
    request = asyncio.create_task(harness.client.get(f"/api/v1/scans/{scan_id}/events"))
    await asyncio.sleep(0.1)
    assert not request.done()
    cli.append_event(_event(scan_id, 2, "phase.progress", done=1))
    await asyncio.sleep(0.1)
    result = cli.load_result(scan_id).model_copy(
        update={
            "status": ScanStatus.COMPLETED,
            "finished_at": datetime.now(timezone.utc),
        }
    )
    cli.save_result(result)
    cli.append_event(_event(scan_id, 3, "scan.finished", status="completed"))
    cli.release(scan_id)
    response = await asyncio.wait_for(request, 10)
    assert [m.id for m in parse_sse(response.text)] == ["1", "2", "3"]


async def test_stored_stream_heartbeats_and_ends_when_deleted(tmp_path: Any) -> None:
    store = RunStore(tmp_path)
    scan_id = "20261208-000000-poll01"
    store.create(
        scan_id,
        _config(),
        result=ScanResult(id=scan_id, target=TARGET, status=ScanStatus.RUNNING),
    )
    first = stored_snapshot(store, scan_id, 0)
    assert first.empty and not first.finished
    ticks = iter(range(1000))

    async def consume() -> list[str]:
        out = []
        async for chunk in stored_stream(
            store,
            scan_id,
            first,
            after=0,
            heartbeat=2.0,
            poll_interval=0.001,
            clock=lambda: float(next(ticks)),
        ):
            out.append(chunk)
            if chunk == HEARTBEAT:
                store.delete(scan_id)
        return out

    chunks = await asyncio.wait_for(consume(), 5)
    assert chunks[0] == PREAMBLE
    assert HEARTBEAT in chunks


def test_stored_snapshot_of_a_finished_scan(tmp_path: Any) -> None:
    store = RunStore(tmp_path)
    scan_id = "20261208-000000-snap01"
    store.create(
        scan_id,
        _config(),
        result=ScanResult(id=scan_id, target=TARGET, status=ScanStatus.COMPLETED),
    )
    store.append_event(_event(scan_id, 1, "scan.started"))
    store.append_event(_event(scan_id, 2, "scan.finished", status="completed"))
    store.release(scan_id)
    snapshot = stored_snapshot(store, scan_id, 0)
    assert snapshot.finished
    assert [e.seq for e in snapshot.events] == [1, 2]
    assert stored_snapshot(store, scan_id, 2).empty


# -------------------------------------------------------------------- units


def test_format_event_is_single_line_json() -> None:
    event = _event("20261208-000000-fmt001", 4, "finding", title="multi\nline")
    text = format_event(event)
    assert text.startswith("id: 4\nevent: finding\ndata: {")
    assert text.endswith("}\n\n")
    assert text.count("\n") == 4


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("", None),
        ("7", 7),
        (" 12 ", 12),
        ("-1", None),
        ("1.5", None),
        ("abc", None),
        ("9" * 19, None),
    ],
)
def test_parse_last_event_id(value: str | None, expected: int | None) -> None:
    assert parse_last_event_id(value) == expected


async def test_streaming_client_reads_until_the_scan_finishes(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()

    async def read() -> str:
        body = ""
        async with harness.client.stream(
            "GET", f"/api/v1/scans/{summary['id']}/events"
        ) as response:
            assert response.status_code == 200
            async for text in response.aiter_text():
                body += text
        return body

    task = asyncio.create_task(read())
    await asyncio.sleep(0.05)
    gate.set()
    body = await asyncio.wait_for(task, 10)
    assert [m.event for m in parse_sse(body)] == ALL_TYPES
