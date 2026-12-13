"""The scan event bus: typed progress events for the CLI, the dashboard and the run store.

:class:`EventBus` fans every :class:`~chaos_kitten.models.scan.ScanEvent` out
to three kinds of consumers:

* **synchronous callbacks** (``subscribe(fn)``) are called inline, in order.
  They must be quick (e.g. update a Rich progress bar); exceptions are logged
  and swallowed.
* **asynchronous callbacks** (``subscribe(async_fn)``) each get their own
  bounded queue and worker task, so a slow consumer (disk, network) never
  blocks the scan. When a queue is full, the oldest *droppable* event
  (``phase.progress`` / ``log``) is discarded first; findings, phase and
  scan lifecycle events are never dropped.
* **streams** (``async for event in bus.stream(after=seq)``) replay the
  bounded history after ``seq`` and then follow live events until
  ``scan.finished`` — exactly what a Server-Sent Events endpoint with
  ``Last-Event-ID`` needs. :meth:`EventBus.next_events` offers the same with a
  timeout, for consumers that interleave heartbeats.

Sequence numbers start at 1 and increase by one per event. The bus is safe to
read from other threads (e.g. a sync web handler calling :meth:`events`);
events are emitted from the scan's event loop.
"""

from __future__ import annotations

import asyncio
import inspect
import itertools
import logging
import threading
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, Final

from chaos_kitten.models.scan import EventType, ScanEvent

logger = logging.getLogger(__name__)

EventCallback = Callable[[ScanEvent], Awaitable[None] | None]
Unsubscribe = Callable[[], None]

#: Event types an overloaded asynchronous subscriber may lose (newest wins).
DROPPABLE_TYPES: Final = frozenset({"phase.progress", "log"})
DEFAULT_HISTORY: Final = 10_000
DEFAULT_QUEUE: Final = 1_000


def _is_async_callable(fn: Any) -> bool:
    if inspect.iscoroutinefunction(fn):
        return True
    call = getattr(fn, "__call__", None)  # noqa: B004 - async callable objects
    return call is not None and inspect.iscoroutinefunction(call)


class _AsyncSubscriber:
    """A bounded queue plus a worker task delivering events to one async callback."""

    def __init__(
        self, callback: Callable[[ScanEvent], Awaitable[None]], maxsize: int
    ) -> None:
        self.callback = callback
        self.maxsize = max(1, maxsize)
        self.queue: deque[ScanEvent] = deque()
        self.dropped = 0
        self.active = True
        self.busy = False
        self._task: asyncio.Task[None] | None = None
        self._wakeup: asyncio.Event | None = None
        self._idle: asyncio.Event | None = None

    def offer(self, event: ScanEvent) -> None:
        if not self.active:
            return
        if len(self.queue) >= self.maxsize:
            for i, queued in enumerate(self.queue):
                if queued.type in DROPPABLE_TYPES:
                    del self.queue[i]
                    self.dropped += 1
                    break
            else:
                if event.type in DROPPABLE_TYPES:
                    self.dropped += 1
                    return
        self.queue.append(event)
        self._kick()

    def _kick(self) -> None:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return  # no loop yet: the worker starts on the next in-loop emit/drain
        if self._wakeup is None:
            self._wakeup = asyncio.Event()
            self._idle = asyncio.Event()
        if self._task is None or self._task.done():
            self._task = asyncio.ensure_future(self._run())
        assert self._idle is not None
        self._idle.clear()
        self._wakeup.set()

    async def _run(self) -> None:
        assert self._wakeup is not None and self._idle is not None
        while self.active:
            while self.queue and self.active:
                event = self.queue.popleft()
                self.busy = True
                try:
                    await self.callback(event)
                except Exception:  # a broken consumer must never break the scan
                    logger.exception("event subscriber failed on %s", event.type)
                finally:
                    self.busy = False
            self._idle.set()
            self._wakeup.clear()
            if self.queue:
                continue
            await self._wakeup.wait()

    async def drain(self, timeout: float | None) -> bool:
        if not self.active:
            return True
        if not self.queue and not self.busy:
            return True
        self._kick()
        assert self._idle is not None
        try:
            await asyncio.wait_for(self._idle.wait(), timeout)
        except asyncio.TimeoutError:
            return False
        return not self.queue

    def close(self) -> None:
        self.active = False
        self.queue.clear()
        task, self._task = self._task, None
        if task is not None and not task.done():
            task.cancel()


class EventBus:
    """Fan-out of scan events with bounded history and replay.

    Args:
        scan_id: stamped on every event (the engine sets it when it starts).
        history: how many recent events are kept for :meth:`events` /
            :meth:`stream` replay (older ones are still in the run store's
            ``events.jsonl``).
        queue_size: per-asynchronous-subscriber queue bound.
    """

    def __init__(
        self,
        scan_id: str = "",
        *,
        history: int = DEFAULT_HISTORY,
        queue_size: int = DEFAULT_QUEUE,
    ) -> None:
        self.scan_id = scan_id
        self._history: deque[ScanEvent] = deque(maxlen=max(1, history))
        self._queue_size = queue_size
        self._seq = 0
        self._lock = threading.Lock()
        self._sync: list[Callable[[ScanEvent], Any]] = []
        self._async: list[_AsyncSubscriber] = []
        self._waiters: set[asyncio.Future[None]] = set()
        self._background: set[asyncio.Future[Any]] = set()
        self._finished_seq: int | None = None
        self._closed = False

    # ------------------------------------------------------------- properties

    @property
    def last_seq(self) -> int:
        """Sequence number of the newest event (``0`` before the first)."""
        return self._seq

    @property
    def finished(self) -> bool:
        """Whether ``scan.finished`` has been emitted."""
        return self._finished_seq is not None

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def dropped(self) -> int:
        """Events discarded by overloaded asynchronous subscribers (diagnostics)."""
        return sum(s.dropped for s in self._async)

    # ------------------------------------------------------------ subscribing

    def subscribe(self, callback: EventCallback) -> Unsubscribe:
        """Register ``callback`` for every future event; returns an unsubscribe function.

        Coroutine functions (and objects with an ``async def __call__``) are
        delivered through a dedicated bounded queue + worker; plain callables
        are invoked inline and must be fast.
        """
        if _is_async_callable(callback):
            sub = _AsyncSubscriber(callback, self._queue_size)  # type: ignore[arg-type]
            with self._lock:
                self._async.append(sub)

            def unsubscribe_async() -> None:
                with self._lock:
                    if sub in self._async:
                        self._async.remove(sub)
                sub.close()

            return unsubscribe_async

        with self._lock:
            self._sync.append(callback)

        def unsubscribe() -> None:
            with self._lock:
                if callback in self._sync:
                    self._sync.remove(callback)

        return unsubscribe

    # --------------------------------------------------------------- emitting

    async def emit(
        self, type: EventType, data: dict[str, Any] | None = None
    ) -> ScanEvent:
        """Create, record and deliver an event; returns it (with its ``seq``)."""
        return self.emit_nowait(type, data)

    def emit_nowait(
        self, type: EventType, data: dict[str, Any] | None = None
    ) -> ScanEvent:
        """Synchronous :meth:`emit` (never blocks; async deliveries are queued)."""
        if self._closed:
            raise RuntimeError("the event bus is closed")
        with self._lock:
            self._seq += 1
            event = ScanEvent(
                seq=self._seq, scan_id=self.scan_id, type=type, data=dict(data or {})
            )
            self._history.append(event)
            if type == "scan.finished":
                self._finished_seq = event.seq
            sync = list(self._sync)
            subs = list(self._async)
            waiters = list(self._waiters)
            self._waiters.clear()
        for callback in sync:
            try:
                outcome = callback(event)
                if inspect.isawaitable(outcome):
                    self._track(outcome)
            except Exception:
                logger.exception("event subscriber failed on %s", event.type)
        for sub in subs:
            sub.offer(event)
        _wake(waiters)
        return event

    def _track(self, awaitable: Awaitable[Any]) -> None:
        """Run an awaitable returned by a 'sync' callback without blocking."""
        try:
            future = asyncio.ensure_future(awaitable)
        except RuntimeError:  # no running loop: cannot await it; avoid a warning
            close = getattr(awaitable, "close", None)
            if callable(close):
                close()
            return
        self._background.add(future)
        future.add_done_callback(self._background.discard)

    def close(self) -> None:
        """Refuse further events and end every :meth:`stream` (after its replay)."""
        with self._lock:
            self._closed = True
            waiters = list(self._waiters)
            self._waiters.clear()
        _wake(waiters)

    async def drain(self, timeout: float | None = 10.0) -> bool:
        """Wait until asynchronous subscribers have processed every queued event.

        Returns ``False`` if ``timeout`` expired first.
        """
        with self._lock:
            subs = list(self._async)
            background = list(self._background)
        ok = True
        for sub in subs:
            ok = await sub.drain(timeout) and ok
        if background:
            done, pending = await asyncio.wait(background, timeout=timeout)
            ok = ok and not pending
        return ok

    # ---------------------------------------------------------------- reading

    def events(self, after: int = 0) -> list[ScanEvent]:
        """Events in the history with ``seq > after`` (oldest first)."""
        with self._lock:
            if not self._history:
                return []
            first = self._history[0].seq
            start = max(0, after - first + 1)
            if start >= len(self._history):
                return []
            return list(itertools.islice(self._history, start, None))

    def _done_after(self, cursor: int) -> bool:
        finished = self._finished_seq
        return self._closed or (finished is not None and cursor >= finished)

    async def next_events(
        self, after: int = 0, *, timeout: float | None = None
    ) -> list[ScanEvent]:
        """Events after ``after``; waits up to ``timeout`` seconds for new ones.

        Returns an empty list on timeout, or immediately when the scan has
        finished (or the bus is closed) and nothing newer exists.
        """
        batch = self.events(after)
        if batch or self._done_after(after):
            return batch
        loop = asyncio.get_running_loop()
        future: asyncio.Future[None] = loop.create_future()
        with self._lock:
            ready = self._seq > after or self._done_after(after)
            if not ready:
                self._waiters.add(future)
        if not ready:
            try:
                await asyncio.wait({future}, timeout=timeout)
            finally:
                with self._lock:
                    self._waiters.discard(future)
                if not future.done():
                    future.cancel()
        return self.events(after)

    async def stream(self, after: int = 0) -> AsyncIterator[ScanEvent]:
        """Replay history after ``after``, then follow live events until ``scan.finished``."""
        cursor = after
        while True:
            batch = await self.next_events(cursor)
            if not batch:
                if self._done_after(cursor):
                    return
                continue
            for event in batch:
                cursor = event.seq
                yield event
                if event.type == "scan.finished":
                    return

    def __aiter__(self) -> AsyncIterator[ScanEvent]:
        return self.stream()


def _wake(waiters: list[asyncio.Future[None]]) -> None:
    for future in waiters:
        if future.done():
            continue
        loop = future.get_loop()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            future.set_result(None)
        else:
            try:
                loop.call_soon_threadsafe(_resolve, future)
            except RuntimeError:  # the waiter's loop is closed: nobody is listening
                pass


def _resolve(future: asyncio.Future[None]) -> None:
    if not future.done():
        future.set_result(None)


__all__ = ["DROPPABLE_TYPES", "EventBus", "EventCallback", "Unsubscribe"]
