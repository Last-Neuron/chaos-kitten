"""EventBus: ordering, history/replay, sync + async subscribers, slow consumers."""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest

from chaos_kitten.engine.events import DROPPABLE_TYPES, EventBus
from chaos_kitten.models.scan import ScanEvent


async def test_sequence_numbers_are_monotonic_and_stamped() -> None:
    bus = EventBus("scan-7")
    first = await bus.emit("scan.started", {"target": "x"})
    second = await bus.emit("log", {"message": "hi"})
    assert (first.seq, second.seq) == (1, 2)
    assert first.scan_id == "scan-7"
    assert bus.last_seq == 2
    assert [e.type for e in bus.events()] == ["scan.started", "log"]


async def test_emit_copies_the_payload() -> None:
    bus = EventBus()
    data: dict[str, Any] = {"n": 1}
    event = await bus.emit("log", data)
    data["n"] = 2
    assert event.data == {"n": 1}


async def test_history_is_bounded_and_replay_skips_older_events() -> None:
    bus = EventBus(history=5)
    for i in range(12):
        await bus.emit("log", {"i": i})
    assert [e.seq for e in bus.events()] == [8, 9, 10, 11, 12]
    assert [e.seq for e in bus.events(after=10)] == [11, 12]
    assert [e.seq for e in bus.events(after=2)] == [8, 9, 10, 11, 12]
    assert bus.events(after=12) == []


async def test_sync_subscribers_receive_events_in_order_and_can_unsubscribe() -> None:
    bus = EventBus()
    received: list[int] = []
    unsubscribe = bus.subscribe(lambda e: received.append(e.seq))
    await bus.emit("log")
    await bus.emit("log")
    unsubscribe()
    unsubscribe()  # idempotent
    await bus.emit("log")
    assert received == [1, 2]


async def test_failing_subscribers_do_not_break_emit(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bus = EventBus()
    good: list[int] = []

    def bad(event: ScanEvent) -> None:
        raise RuntimeError("subscriber bug")

    bus.subscribe(bad)
    bus.subscribe(lambda e: good.append(e.seq))
    await bus.emit("log")
    assert good == [1]
    assert "subscriber failed" in caplog.text


async def test_async_subscribers_get_every_event_in_order() -> None:
    bus = EventBus()
    received: list[int] = []

    async def consumer(event: ScanEvent) -> None:
        await asyncio.sleep(0)
        received.append(event.seq)

    bus.subscribe(consumer)
    for _ in range(20):
        await bus.emit("finding", {"id": "x"})
    assert await bus.drain(timeout=5)
    assert received == list(range(1, 21))


async def test_slow_async_subscriber_never_blocks_the_emitter() -> None:
    bus = EventBus(queue_size=4)
    gate = asyncio.Event()
    received: list[ScanEvent] = []

    async def slow(event: ScanEvent) -> None:
        await gate.wait()
        received.append(event)

    bus.subscribe(slow)
    loop = asyncio.get_running_loop()
    started = loop.time()
    await bus.emit("scan.started")
    for i in range(50):
        await bus.emit("phase.progress", {"done": i})
    await bus.emit("finding", {"id": "f1"})
    await bus.emit("scan.finished", {"status": "completed"})
    assert loop.time() - started < 0.5  # emit did not wait for the consumer
    gate.set()
    assert await bus.drain(timeout=5)
    types = [e.type for e in received]
    # progress may be dropped, lifecycle events and findings never are
    assert types[0] == "scan.started"
    assert "finding" in types and types[-1] == "scan.finished"
    assert types.count("phase.progress") < 50
    assert bus.dropped > 0
    assert "phase.progress" in DROPPABLE_TYPES and "finding" not in DROPPABLE_TYPES


async def test_async_subscriber_errors_are_contained() -> None:
    bus = EventBus()
    seen: list[int] = []

    async def flaky(event: ScanEvent) -> None:
        if event.seq == 1:
            raise RuntimeError("first one fails")
        seen.append(event.seq)

    bus.subscribe(flaky)
    await bus.emit("log")
    await bus.emit("log")
    assert await bus.drain(timeout=5)
    assert seen == [2]


async def test_async_unsubscribe_stops_delivery() -> None:
    bus = EventBus()
    seen: list[int] = []

    async def consumer(event: ScanEvent) -> None:
        seen.append(event.seq)

    unsubscribe = bus.subscribe(consumer)
    await bus.emit("log")
    await bus.drain(timeout=5)
    unsubscribe()
    await bus.emit("log")
    await bus.drain(timeout=5)
    assert seen == [1]


async def test_stream_replays_then_follows_live_until_finished() -> None:
    bus = EventBus()
    await bus.emit("scan.started")
    await bus.emit("log", {"message": "a"})

    async def produce() -> None:
        await asyncio.sleep(0.01)
        await bus.emit("finding", {"id": "f"})
        await asyncio.sleep(0.01)
        await bus.emit("scan.finished", {"status": "completed"})
        await bus.emit("log", {"message": "after the end"})

    producer = asyncio.ensure_future(produce())
    got = [e.seq async for e in bus.stream(after=1)]
    await producer
    assert got == [2, 3, 4]
    assert bus.finished
    # a late subscriber replays everything and stops at scan.finished
    assert [e.type async for e in bus] == [
        "scan.started",
        "log",
        "finding",
        "scan.finished",
    ]


async def test_next_events_times_out_and_returns_immediately_when_done() -> None:
    bus = EventBus()
    assert await bus.next_events(0, timeout=0.01) == []
    await bus.emit("scan.finished")
    assert [e.seq for e in await bus.next_events(0, timeout=5)] == [1]
    assert await bus.next_events(1, timeout=5) == []  # finished: no waiting


async def test_close_ends_streams_and_refuses_new_events() -> None:
    bus = EventBus()
    await bus.emit("log")

    async def consume() -> list[int]:
        return [e.seq async for e in bus.stream()]

    consumer = asyncio.ensure_future(consume())
    await asyncio.sleep(0.01)
    bus.close()
    assert await asyncio.wait_for(consumer, timeout=5) == [1]
    assert bus.closed
    with pytest.raises(RuntimeError):
        await bus.emit("log")


async def test_events_emitted_from_another_thread_wake_waiters() -> None:
    bus = EventBus()

    def emit_later() -> None:
        bus.emit_nowait("scan.finished", {"status": "completed"})

    waiter = asyncio.ensure_future(bus.next_events(0, timeout=5))
    await asyncio.sleep(0.01)
    thread = threading.Thread(target=emit_later)
    thread.start()
    thread.join()
    events = await asyncio.wait_for(waiter, timeout=5)
    assert [e.type for e in events] == ["scan.finished"]


async def test_coroutine_returned_by_a_sync_callable_is_scheduled() -> None:
    bus = EventBus()
    seen: list[int] = []

    async def record(seq: int) -> None:
        seen.append(seq)

    bus.subscribe(lambda e: record(e.seq))
    await bus.emit("log")
    assert await bus.drain(timeout=5)
    assert seen == [1]


async def test_object_with_async_call_is_an_async_subscriber() -> None:
    class Sink:
        def __init__(self) -> None:
            self.seen: list[int] = []

        async def __call__(self, event: ScanEvent) -> None:
            self.seen.append(event.seq)

    sink = Sink()
    bus = EventBus()
    bus.subscribe(sink)
    await bus.emit("log")
    await bus.drain(timeout=5)
    assert sink.seen == [1]
