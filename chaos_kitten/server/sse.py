"""Server-Sent Events for ``GET /api/v1/scans/{id}/events``.

Wire format (one event)::

    id: 12
    event: phase.progress
    data: {"seq": 12, "scan_id": "...", "type": "phase.progress", "ts": "...", "data": {...}}

Two sources:

* :func:`live_stream` — a scan managed by this server: replay the scan's
  :class:`~chaos_kitten.engine.EventBus` history after the client's cursor
  (older events that fell out of the bounded history come from
  ``events.jsonl``), then follow live events;
* :func:`stored_stream` — any other scan: replay ``events.jsonl``; if the scan
  is still being run by another process (e.g. the CLI), keep polling the file.

Both end after ``scan.finished`` and send a comment line as heartbeat while
idle. A finished scan whose log lacks ``scan.finished`` (its process died) gets
a synthetic one, so clients always learn the final status and stop
reconnecting.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from typing import Final

from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.store import RunStore, ScanSummary
from chaos_kitten.models.scan import ScanEvent

#: Sent first: a comment, then the reconnection delay for ``EventSource``.
PREAMBLE: Final = ": connected to the chaos-kitten event stream\nretry: 3000\n\n"
#: Keep-alive comment (ignored by ``EventSource``).
HEARTBEAT: Final = ": keep-alive\n\n"
#: Response headers of the event stream.
STREAM_HEADERS: Final = {
    "Cache-Control": "no-cache, no-store, no-transform",
    "X-Accel-Buffering": "no",
}


def format_event(event: ScanEvent) -> str:
    """One event in the SSE wire format (the JSON is always a single line)."""
    payload = event.model_dump_json()
    return f"id: {event.seq}\nevent: {event.type}\ndata: {payload}\n\n"


def parse_last_event_id(value: str | None) -> int | None:
    """The sequence number of a ``Last-Event-ID`` header (``None`` if absent/garbage)."""
    if value is None:
        return None
    text = value.strip()
    if not text.isdigit() or len(text) > 18:
        return None
    return int(text)


# ------------------------------------------------------------------ live scans


async def live_stream(
    bus: EventBus,
    store: RunStore,
    scan_id: str,
    after: int,
    *,
    heartbeat: float,
) -> AsyncIterator[str]:
    """Replay ``bus`` after ``after``, follow it live, end after ``scan.finished``."""
    yield PREAMBLE
    cursor = after
    while True:
        batch = await bus.next_events(cursor, timeout=heartbeat)
        if not batch:
            if bus.finished or bus.closed:
                return
            yield HEARTBEAT
            continue
        if batch[0].seq > cursor + 1:  # older events left the bounded history
            stored = await asyncio.to_thread(store.load_events, scan_id, cursor)
            for event in stored:
                if event.seq >= batch[0].seq:
                    break
                yield format_event(event)
                cursor = event.seq
        for event in batch:
            if event.seq <= cursor:
                continue
            yield format_event(event)
            cursor = event.seq
            if event.type == "scan.finished":
                return


# ---------------------------------------------------------------- stored scans


@dataclass(frozen=True)
class StoredSnapshot:
    """What ``events.jsonl`` holds after a cursor, and whether more can come."""

    events: list[ScanEvent]
    finished: bool

    @property
    def empty(self) -> bool:
        return not self.events


def stored_snapshot(store: RunStore, scan_id: str, after: int) -> StoredSnapshot:
    """Read the stored events after ``after`` (blocking; run in a thread).

    The scan counts as finished once its summary is terminal *and* no live
    process owns it any more (the engine releases ownership only after the
    final event is on disk). A finished scan without ``scan.finished`` in its
    log gets a synthetic one.

    Raises:
        ScanNotFoundError: no such scan.
    """
    summary = store.load_summary(scan_id)
    finished = summary.status.is_terminal and not store.is_live(scan_id)
    events = store.load_events(scan_id, 0)
    newer = [e for e in events if e.seq > after]
    if finished and not any(e.type == "scan.finished" for e in events):
        last = max((e.seq for e in events), default=0)
        synthetic = _synthetic_finish(summary, last + 1)
        if synthetic.seq > after:
            newer.append(synthetic)
    return StoredSnapshot(events=newer, finished=finished)


def _synthetic_finish(summary: ScanSummary, seq: int) -> ScanEvent:
    return ScanEvent(
        seq=seq,
        scan_id=summary.id,
        type="scan.finished",
        ts=summary.finished_at or summary.started_at,
        data={
            "status": summary.status.value,
            "stats": summary.stats.model_dump(mode="json"),
            "findings": summary.stats.findings,
            "max_severity": summary.max_severity,
            "synthetic": True,
        },
    )


async def stored_stream(
    store: RunStore,
    scan_id: str,
    first: StoredSnapshot,
    *,
    after: int,
    heartbeat: float,
    poll_interval: float = 1.0,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[str]:
    """Replay ``first``; while the scan runs elsewhere, poll ``events.jsonl`` for more."""
    yield PREAMBLE
    cursor = after
    snapshot = first
    last_write = clock()
    while True:
        for event in snapshot.events:
            if event.seq <= cursor:
                continue
            yield format_event(event)
            cursor = event.seq
            last_write = clock()
            if event.type == "scan.finished":
                return
        if snapshot.finished:
            return
        await asyncio.sleep(poll_interval)
        if clock() - last_write >= heartbeat:
            yield HEARTBEAT
            last_write = clock()
        try:
            snapshot = await asyncio.to_thread(stored_snapshot, store, scan_id, cursor)
        except Exception:  # deleted meanwhile, or unreadable: end the stream
            return


__all__ = [
    "HEARTBEAT",
    "PREAMBLE",
    "STREAM_HEADERS",
    "StoredSnapshot",
    "format_event",
    "live_stream",
    "parse_last_event_id",
    "stored_snapshot",
    "stored_stream",
]
