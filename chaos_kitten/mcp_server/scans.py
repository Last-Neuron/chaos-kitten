"""Run scans for the MCP server: capped concurrency, hard limits, a guarded network.

:class:`ScanService` starts each scan as an :mod:`asyncio` task running a
:class:`~chaos_kitten.engine.ScanEngine` that

* persists to the shared :class:`~chaos_kitten.engine.RunStore` (so
  ``chaos-kitten scans``, ``chaos-kitten report`` and the dashboard see it);
* opens every connection through a :class:`~.guard.GuardedTransport`, so the
  target allowlist holds for redirects, spec downloads and token endpoints,
  and against DNS answers that change during the scan;
* never uses the optional LLM assistant (scans started by an agent stay
  deterministic and send nothing to an LLM provider);
* is cancelled by a watchdog if it outlives ``max_duration`` plus a grace
  period (``safety.max_duration`` normally ends it first, as ``incomplete``).

More than ``max_concurrent_scans`` running scans are refused, not queued.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.paths import new_scan_id
from chaos_kitten.engine.scanner import ExecutorFactory, ScanEngine
from chaos_kitten.engine.store import RunStore
from chaos_kitten.exceptions import ScanError
from chaos_kitten.http.audit import AuditSink
from chaos_kitten.http.executor import MAX_BURST, HttpExecutor
from chaos_kitten.mcp_server.guard import GuardedTransport, TargetGuard
from chaos_kitten.mcp_server.settings import McpServerSettings
from chaos_kitten.models.scan import ScanEvent, ScanResult

logger = logging.getLogger(__name__)

#: ``transport_factory(config)`` → the transport of one scan's executor.
TransportFactory = Callable[[ChaosKittenConfig], httpx.AsyncBaseTransport]


class EngineLike(Protocol):
    """What the service needs from a scan engine (:class:`ScanEngine` satisfies it)."""

    @property
    def result(self) -> ScanResult | None: ...

    async def run(self) -> ScanResult: ...

    def cancel(self) -> None: ...


class EngineFactory(Protocol):
    """Builds the engine of one scan (tests inject fakes)."""

    def __call__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        executor_factory: ExecutorFactory,
    ) -> EngineLike: ...


def default_engine_factory(
    config: ChaosKittenConfig,
    *,
    store: RunStore,
    events: EventBus,
    scan_id: str,
    name: str | None,
    executor_factory: ExecutorFactory,
) -> EngineLike:
    """A real :class:`ScanEngine` without an LLM assistant."""
    return ScanEngine(
        config,
        store=store,
        events=events,
        scan_id=scan_id,
        name=name,
        llm=None,
        executor_factory=executor_factory,
    )


@dataclass
class RunProgress:
    """What a running scan is doing, folded from its events."""

    phase: str | None = None
    done: int = 0
    total: int = 0
    requests: int = 0
    findings: int = 0
    events: int = 0

    def update(self, event: ScanEvent) -> None:
        """Fold one engine event (a synchronous :class:`EventBus` subscriber)."""
        self.events += 1
        data = event.data
        if event.type == "phase.started":
            phase = data.get("phase")
            self.phase = phase if isinstance(phase, str) else self.phase
            self.done = self.total = 0
        elif event.type == "phase.progress":
            for name in ("done", "total", "requests"):
                value = data.get(name)
                if isinstance(value, int) and not isinstance(value, bool):
                    setattr(self, name, max(0, value))
        elif event.type == "finding":
            self.findings += 1
        elif event.type == "scan.finished":
            self.phase = "finished"

    def as_dict(self) -> dict[str, Any]:
        return {
            "phase": (self.phase or "starting")[:32],
            "phase_done": self.done,
            "phase_total": self.total,
            "requests_sent": self.requests,
            "findings_so_far": self.findings,
        }

    def message(self) -> str:
        """A one-line progress message (no target-controlled text)."""
        phase = (self.phase or "starting")[:32]
        step = f" {self.done}/{self.total}" if self.total else ""
        return (
            f"phase {phase}{step}, {self.requests} requests, {self.findings} finding(s)"
        )


@dataclass
class ManagedScan:
    """A scan started by this server process."""

    scan_id: str
    name: str | None
    target: str
    destructive: bool
    max_requests: int
    engine: EngineLike
    events: EventBus
    started: float
    progress: RunProgress = field(default_factory=RunProgress)
    done: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[None] | None = None
    result: ScanResult | None = None
    error: str | None = None
    cancel_requested: bool = False
    expired: bool = False
    transports: list[httpx.AsyncBaseTransport] = field(default_factory=list)
    kill_handle: asyncio.TimerHandle | None = None
    #: Notes for the agent about how the scan was set up (trusted text).
    notes: list[str] = field(default_factory=list)

    @property
    def finished(self) -> bool:
        return self.done.is_set()


class ScanService:
    """Start, follow, cancel and stop scans (see the module docstring).

    Args:
        settings: the server's limits.
        guard: the target guard applied to every connection.
        store: the run store (default: ``RunStore(settings.data_dir)``).
        engine_factory: builds engines (tests).
        transport_factory: builds each scan's HTTP transport (default: a
            :class:`GuardedTransport`; tests may route to an in-process app).
        clock: monotonic clock.
    """

    def __init__(
        self,
        settings: McpServerSettings,
        guard: TargetGuard,
        *,
        store: RunStore | None = None,
        engine_factory: EngineFactory | None = None,
        transport_factory: TransportFactory | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.settings = settings
        self.guard = guard
        self.store = store if store is not None else RunStore(settings.data_dir)
        self._engine_factory: EngineFactory = engine_factory or default_engine_factory
        self._transport_factory = transport_factory
        self._clock = clock
        self._scans: dict[str, ManagedScan] = {}
        self._start_lock = asyncio.Lock()
        self._closing = False

    # ------------------------------------------------------------- queries

    def get(self, scan_id: str) -> ManagedScan | None:
        """The scan with this id if this process started it and it is still known."""
        return self._scans.get(scan_id)

    def running(self) -> list[ManagedScan]:
        return [m for m in self._scans.values() if not m.finished]

    # --------------------------------------------------------------- start

    def _make_transport(self, config: ChaosKittenConfig) -> httpx.AsyncBaseTransport:
        if self._transport_factory is not None:
            return self._transport_factory(config)
        return GuardedTransport(
            self.guard,
            config.executor,
            max_connections=max(config.executor.max_concurrency, MAX_BURST),
        )

    def _executor_factory(
        self, transports: list[httpx.AsyncBaseTransport]
    ) -> ExecutorFactory:
        def build(
            config: ChaosKittenConfig,
            *,
            audit: AuditSink | None = None,
            scan_id: str | None = None,
        ) -> HttpExecutor:
            transport = self._make_transport(config)
            transports.append(transport)
            return HttpExecutor(
                config, transport=transport, audit=audit, scan_id=scan_id
            )

        return build

    async def start(
        self,
        config: ChaosKittenConfig,
        *,
        name: str | None = None,
        notes: list[str] | None = None,
    ) -> ManagedScan:
        """Start a scan of ``config`` in the background.

        ``notes`` are shown to the agent with the scan (see
        :meth:`ChaosKittenTools.build_scan_config`).

        Raises:
            ScanError: the server is shutting down or the concurrency limit is reached.
        """
        async with self._start_lock:
            if self._closing:
                raise ScanError("the MCP server is shutting down")
            running = self.running()
            limit = self.settings.max_concurrent_scans
            if len(running) >= limit:
                raise ScanError(
                    f"{len(running)} scan(s) already running; this server allows {limit} at a time",
                    hint="Wait for one with get_scan(scan_id, wait_seconds=...) or stop it "
                    "with cancel_scan(scan_id).",
                )
            scan_id = new_scan_id()
            while await asyncio.to_thread(self.store.exists, scan_id):
                scan_id = new_scan_id()  # pragma: no cover - 1 in 16M per second
            bus = EventBus(scan_id)
            transports: list[httpx.AsyncBaseTransport] = []
            engine = self._engine_factory(
                config,
                store=self.store,
                events=bus,
                scan_id=scan_id,
                name=name,
                executor_factory=self._executor_factory(transports),
            )
            managed = ManagedScan(
                scan_id=scan_id,
                name=name,
                target=config.target.base_url,
                destructive=config.safety.destructive_mode,
                max_requests=config.safety.max_requests or 0,
                engine=engine,
                events=bus,
                started=self._clock(),
                transports=transports,
                notes=list(notes or []),
            )
            bus.subscribe(managed.progress.update)
            self._scans[scan_id] = managed
            managed.task = asyncio.create_task(
                self._run(managed), name=f"mcp-scan-{scan_id}"
            )
        logger.info("scan %s started (target %s)", scan_id, config.target.base_url)
        return managed

    async def _run(self, managed: ManagedScan) -> None:
        loop = asyncio.get_running_loop()
        limit = self.settings.max_duration + self.settings.watchdog_grace
        watchdog = loop.call_later(limit, self._expire, managed)
        try:
            managed.result = await managed.engine.run()
        except asyncio.CancelledError:
            # Our own cancellation (shutdown or the watchdog's last resort):
            # the engine saved its partial result before re-raising.
            managed.result = managed.engine.result
            if managed.result is None:
                managed.error = "the scan was stopped before it produced a result"
        except Exception as exc:  # a bug: keep the server alive and report it
            logger.exception("scan %s crashed", managed.scan_id)
            managed.result = managed.engine.result
            managed.error = f"internal error: {type(exc).__name__}"
        finally:
            watchdog.cancel()
            if managed.kill_handle is not None:
                managed.kill_handle.cancel()
            for transport in managed.transports:
                try:
                    await transport.aclose()
                except Exception as exc:  # pragma: no cover - best effort
                    logger.debug("closing a transport failed: %s", exc)
            managed.done.set()
            if managed.result is not None:
                logger.info(
                    "scan %s finished: %s", managed.scan_id, managed.result.status.value
                )

    def _expire(self, managed: ManagedScan) -> None:
        """Watchdog: the scan outlived its time limit; cancel it, then kill it."""
        if managed.finished:
            return
        managed.expired = True
        logger.warning(
            "scan %s exceeded the %gs limit and is being cancelled",
            managed.scan_id,
            self.settings.max_duration,
        )
        managed.engine.cancel()
        grace = max(5.0, self.settings.watchdog_grace)
        managed.kill_handle = asyncio.get_running_loop().call_later(
            grace, self._kill, managed
        )

    @staticmethod
    def _kill(managed: ManagedScan) -> None:
        task = managed.task
        if task is not None and not task.done():
            logger.error(
                "scan %s did not stop after cancellation; killing it", managed.scan_id
            )
            task.cancel()

    # ------------------------------------------------------- wait / cancel

    async def wait(self, managed: ManagedScan, timeout: float) -> bool:
        """Wait up to ``timeout`` seconds for the scan; ``True`` once it finished.

        Cancelling the caller (e.g. the agent's request) never cancels the scan.
        """
        if managed.finished:
            return True
        if timeout <= 0:
            return False
        try:
            await asyncio.wait_for(managed.done.wait(), timeout)
        except asyncio.TimeoutError:
            return False
        return True

    def cancel(self, scan_id: str) -> ManagedScan | None:
        """Ask a running scan of this process to stop (``None`` if not running here)."""
        managed = self._scans.get(scan_id)
        if managed is None or managed.finished:
            return None
        managed.cancel_requested = True
        managed.engine.cancel()
        return managed

    async def shutdown(self, timeout: float = 15.0) -> None:
        """Cancel every running scan and wait (up to ``timeout``) for their results."""
        self._closing = True
        running = self.running()
        for managed in running:
            managed.cancel_requested = True
            managed.engine.cancel()
        tasks = [m.task for m in running if m.task is not None and not m.task.done()]
        if not tasks:
            return
        _done, pending = await asyncio.wait(tasks, timeout=max(timeout, 0.01))
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending, timeout=5.0)
            logger.warning("%d scan(s) did not stop in time", len(pending))


__all__ = [
    "EngineFactory",
    "EngineLike",
    "ManagedScan",
    "RunProgress",
    "ScanService",
    "TransportFactory",
    "default_engine_factory",
]
