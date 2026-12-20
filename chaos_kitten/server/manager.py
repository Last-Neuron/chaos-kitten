"""Run scans inside the server process: a bounded pool of :class:`ScanEngine` tasks.

:class:`ScanManager` turns a :class:`~chaos_kitten.server.schemas.ScanRequest`
into a validated :class:`~chaos_kitten.config.ChaosKittenConfig`, reserves the
scan's run directory (so the scan shows up as ``pending`` at once), and runs
the engine as an :mod:`asyncio` task once one of ``max_concurrent`` slots is
free. Scans can be cancelled while queued or running, and deleted.

Every scan gets its own :class:`~chaos_kitten.engine.EventBus`, which the SSE
endpoint follows while the scan is managed here; once a scan is over, its
events are replayed from the run store's ``events.jsonl``.

Request values are never ``${ENV}``-expanded (that would let an API client
read the server's environment, e.g. LLM API keys, by sending them to a target
it controls); only the operator's ``scan_defaults`` are.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
from collections.abc import AsyncIterator, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Protocol

from pydantic import ValidationError

from chaos_kitten.config.loader import (
    build_config,
    deep_merge,
    expand_env,
    format_validation_error,
    migrate_legacy,
)
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.paths import new_scan_id
from chaos_kitten.engine.scanner import ExecutorFactory, ScanEngine
from chaos_kitten.engine.store import (
    HEARTBEAT_INTERVAL,
    RunStore,
    ScanNotFoundError,
    ScanSummary,
    is_stale_settlement,
)
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.http.scope import ScopePolicy
from chaos_kitten.llm.base import LLMAssistant
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.server.errors import (
    ApiError,
    clean_validation_errors,
    conflict,
    not_found,
    validation_error,
)
from chaos_kitten.server.schemas import SafetyOptions, ScanRequest, SpecPreviewRequest
from chaos_kitten.server.specs import (
    sniff_spec_kind,
    spec_error_message,
    spec_file_name,
    write_private_file,
)

logger = logging.getLogger(__name__)

#: Placeholder target used to validate the operator defaults on their own.
_PLACEHOLDER_TARGET: Final = "http://placeholder.invalid"
#: Seconds :meth:`ScanManager.delete` waits for a cancelled scan to stop.
DELETE_WAIT: Final = 30.0
#: Seconds :meth:`ScanManager.cancel` waits for a queued scan to settle.
CANCEL_WAIT: Final = 5.0


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- engine seams


class EngineLike(Protocol):
    """What the manager needs from a scan engine (:class:`ScanEngine` satisfies it)."""

    async def run(self) -> ScanResult: ...

    def cancel(self) -> None: ...


class EngineFactory(Protocol):
    """Builds the engine for one scan (tests inject fakes)."""

    def __call__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        llm: LLMAssistant | None,
    ) -> EngineLike: ...


#: ``llm_factory(config)`` → the optional LLM assistant for a scan (blocking; run in a thread).
LLMFactory = Callable[[ChaosKittenConfig], "LLMAssistant | None"]


def default_llm_factory(config: ChaosKittenConfig) -> LLMAssistant | None:
    """The assistant from ``config.llm`` (``None`` when unavailable; never raises).

    The scan's configured secret values (identity tokens, passwords, API
    keys, sensitive ``target.headers``) are handed to the assistant so they
    are masked in every prompt, even where the target reflected them into
    evidence.
    """
    from chaos_kitten.http.redaction import config_secrets
    from chaos_kitten.llm import create_assistant

    try:
        return create_assistant(
            config.llm,
            allowed_hosts=[config.target.host],
            secrets=config_secrets(config),
        )
    except Exception as exc:  # an LLM problem must never stop a scan
        logger.warning("AI assistant off: %s: %s", type(exc).__name__, exc)
        return None


def scan_engine_factory(
    executor_factory: ExecutorFactory | None = None,
) -> EngineFactory:
    """An :class:`EngineFactory` building real :class:`ScanEngine` instances."""

    def build(
        config: ChaosKittenConfig,
        *,
        store: RunStore,
        events: EventBus,
        scan_id: str,
        name: str | None,
        llm: LLMAssistant | None,
    ) -> EngineLike:
        return ScanEngine(
            config,
            store=store,
            events=events,
            scan_id=scan_id,
            name=name,
            llm=llm,
            executor_factory=executor_factory,
        )

    return build


# ------------------------------------------------------------------ run store


class ServerRunStore(RunStore):
    """A :class:`RunStore` whose scan directories can be reserved before the engine starts.

    The manager :meth:`reserve`\\ s a scan when it is submitted (directory,
    redacted ``config.json``, owner file and a ``pending`` ``scan.json``), so
    queued scans are listed and survive as ``incomplete`` if the server dies.
    When the engine later calls :meth:`create` for a reserved id, only the
    result is (re)written instead of failing because the directory exists.
    """

    def __init__(self, root: str | Path | None = None, **kwargs: Any) -> None:
        super().__init__(root, **kwargs)
        self._reserved: set[str] = set()
        self._reserve_lock = threading.Lock()
        #: Scans whose final (terminal) result this process saved.
        self._settled: set[str] = set()
        # The store's own (reentrant) lock: RunStore._settle saves under it,
        # so a second lock here could be taken in the opposite order.
        self._settle_lock = self._lock

    def save_result(self, result: ScanResult) -> None:
        """Save ``result``, but never replace a final result with a non-final one.

        A worker thread the engine started before it was cancelled (e.g. the
        initial ``running`` save during setup) can finish after the final
        result was written; that late write is dropped. So is an
        "interrupted" ``INCOMPLETE`` written by a reader that raced with the
        engine's final save (a backstop: :meth:`RunStore._settle` re-checks
        under the lock already).
        """
        with self._settle_lock:
            if result.id in self._settled and is_stale_settlement(result):
                logger.warning(
                    "scan %s: ignored an 'interrupted' state saved after its final "
                    "result",
                    result.id,
                )
                return
            if result.status.is_terminal:
                self._settled.add(result.id)
            elif result.id in self._settled:
                logger.debug("scan %s: late non-final save ignored", result.id)
                return
            super().save_result(result)

    def delete(self, scan_id: str) -> bool:
        with self._settle_lock:
            self._settled.discard(scan_id)
        self.unreserve(scan_id)
        return super().delete(scan_id)

    def reserve(
        self, scan_id: str, config: ChaosKittenConfig, result: ScanResult
    ) -> Path:
        directory = super().create(scan_id, config, result=result)
        with self._reserve_lock:
            self._reserved.add(scan_id)
        return directory

    def unreserve(self, scan_id: str) -> None:
        with self._reserve_lock:
            self._reserved.discard(scan_id)

    def create(
        self,
        scan_id: str,
        config: ChaosKittenConfig,
        *,
        result: ScanResult | None = None,
    ) -> Path:
        with self._reserve_lock:
            reserved = scan_id in self._reserved
            self._reserved.discard(scan_id)
        if not reserved:
            return super().create(scan_id, config, result=result)
        directory = self.path(scan_id)
        if result is not None:
            self.save_result(result)
        return directory


# --------------------------------------------------------------- managed scans


@dataclass
class ManagedScan:
    """A scan submitted to this server that has not finished yet."""

    scan_id: str
    config: ChaosKittenConfig
    name: str | None
    events: EventBus
    task: asyncio.Task[None] | None = None
    engine: EngineLike | None = None
    cancel_requested: bool = False
    #: ``True`` once the task's coroutine began executing (a task cancelled
    #: before that never runs its ``except``/``finally`` blocks).
    started: bool = False
    done: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def state(self) -> str:
        if self.done.is_set():
            return "finished"
        return "running" if self.engine is not None else "queued"


class ScanManager:
    """Submit, run, cancel and delete scans (see the module docstring).

    Args:
        store: where scans are persisted.
        max_concurrent: scans running at the same time.
        max_queued: queued scans accepted before new submissions are refused.
        scan_defaults: operator configuration every request is merged over
            (``${ENV}`` references are expanded here, and only here).
        engine_factory: builds each scan's engine (default: :class:`ScanEngine`).
        executor_factory: passed to the default engine factory (tests route
            HTTP to an in-process fake target with it).
        llm_factory: builds each scan's LLM assistant (default:
            :func:`default_llm_factory`).

    Raises:
        ConfigError: ``scan_defaults`` is not a valid configuration.
    """

    def __init__(
        self,
        store: ServerRunStore,
        *,
        max_concurrent: int = 2,
        max_queued: int = 100,
        scan_defaults: Mapping[str, Any] | None = None,
        engine_factory: EngineFactory | None = None,
        executor_factory: ExecutorFactory | None = None,
        llm_factory: LLMFactory | None = None,
    ) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be at least 1")
        self.store = store
        self.max_concurrent = max_concurrent
        self.max_queued = max_queued
        self._engine_factory = engine_factory or scan_engine_factory(executor_factory)
        #: Builds the HTTP client of MCP previews (``None``: :class:`HttpExecutor`).
        self.executor_factory = executor_factory
        self._llm_factory = llm_factory or default_llm_factory
        self._defaults = self._prepare_defaults(dict(scan_defaults or {}))
        self.default_config = build_config(
            deep_merge(
                dict(scan_defaults or {}), {"target": {"base_url": _PLACEHOLDER_TARGET}}
            )
        )
        self._slots = asyncio.Semaphore(max_concurrent)
        self._scans: dict[str, ManagedScan] = {}
        self._closing = False
        #: Seconds between two heartbeats of a managed scan's owner file.
        self.heartbeat_interval = HEARTBEAT_INTERVAL

    @staticmethod
    def _prepare_defaults(raw: dict[str, Any]) -> dict[str, Any]:
        expanded, _notes = migrate_legacy(expand_env(raw))
        expanded.pop("version", None)
        return expanded

    # ------------------------------------------------------------ queries

    def get(self, scan_id: str) -> ManagedScan | None:
        """The managed (queued or running) scan with this id, if any."""
        return self._scans.get(scan_id)

    def active(self) -> list[ManagedScan]:
        return list(self._scans.values())

    @property
    def running_count(self) -> int:
        return sum(1 for m in self._scans.values() if m.state == "running")

    @property
    def queued_count(self) -> int:
        return sum(1 for m in self._scans.values() if m.state == "queued")

    # --------------------------------------------------------- configuration

    def build_config(
        self, request: ScanRequest, *, spec: str | None
    ) -> ChaosKittenConfig:
        """Merge ``request`` over the defaults and validate it (no env expansion).

        Raises:
            ApiError: ``422`` with pydantic-style ``details`` when invalid.
        """
        overrides = request_overrides(request, spec=spec)
        auth = overrides.pop("auth", None)
        raw = deep_merge(self._defaults, overrides)
        if auth is not None:
            raw["auth"] = auth
        raw.setdefault("version", 1)
        try:
            return ChaosKittenConfig.model_validate(raw)
        except ValidationError as exc:
            details = [
                _request_loc(item) for item in clean_validation_errors(exc.errors())
            ]
            raise ApiError(
                422,
                format_validation_error(exc),
                code="validation_error",
                details=details,
            ) from exc

    def preview_config(
        self, request: SpecPreviewRequest, *, base_url: str
    ) -> ChaosKittenConfig:
        """The scan configuration an MCP preview stands for (no spec, no env expansion).

        Built exactly like a scan's (:meth:`build_config`), so the MCP
        endpoints, the ``default`` identity and the scope are validated the
        same way; error locations name the preview's fields.

        Raises:
            ApiError: ``422`` when invalid.
        """
        scan_request = ScanRequest(
            target=base_url,
            mcp_endpoints=request.mcp_endpoints,
            auth=request.auth,
            safety=SafetyOptions(allowed_domains=request.allowed_domains)
            if request.allowed_domains is not None
            else None,
        )
        try:
            return self.build_config(scan_request, spec=None)
        except ApiError as exc:
            exc.details = _preview_details(exc.details)
            raise

    # ------------------------------------------------------------- submit

    async def submit(self, request: ScanRequest) -> ScanSummary:
        """Validate ``request``, reserve its run directory and queue it.

        Raises:
            ApiError: ``422`` invalid request / spec, ``429`` too many queued
                scans, ``503`` while shutting down.
        """
        if self._closing:
            raise ApiError(503, "The server is shutting down.", code="unavailable")
        if len(self._scans) >= self.max_concurrent + self.max_queued:
            raise ApiError(
                429,
                f"Too many scans are queued ({self.queued_count}); try again later.",
                code="too_many_scans",
            )
        scan_id = new_scan_id()
        while self.store.exists(scan_id):  # pragma: no cover - 1 in 16M per second
            scan_id = new_scan_id()
        spec_text = request.spec_content
        spec_name: str | None = None
        if spec_text is not None:
            try:
                kind = await asyncio.to_thread(
                    sniff_spec_kind, spec_text, request.spec_format or "auto"
                )
            except ChaosKittenError as exc:
                raise validation_error(
                    spec_error_message(exc), loc=("body", "spec_content")
                ) from exc
            spec_name = spec_file_name(kind, spec_text)
        spec_path = str(self.store.path(scan_id) / spec_name) if spec_name else None
        config = self.build_config(request, spec=spec_path or request.spec_url)
        if request.spec_url and spec_path is None:
            _check_spec_url_scope(config, request.spec_url)
        pending = ScanResult(
            id=scan_id,
            name=request.name,
            status=ScanStatus.PENDING,
            target=config.target.base_url,
            spec_source=config.target.spec,
            started_at=_utcnow(),
        )
        await asyncio.to_thread(self.store.reserve, scan_id, config, pending)
        if spec_text is not None and spec_path is not None:
            try:
                await asyncio.to_thread(write_private_file, Path(spec_path), spec_text)
            except OSError as exc:
                self.store.unreserve(scan_id)
                await asyncio.to_thread(self.store.delete, scan_id)
                raise ApiError(500, f"Could not save the uploaded spec: {exc}") from exc
        managed = ManagedScan(
            scan_id=scan_id, config=config, name=request.name, events=EventBus(scan_id)
        )
        self._scans[scan_id] = managed
        managed.task = asyncio.create_task(self._run(managed), name=f"scan-{scan_id}")
        logger.info("scan %s queued (target %s)", scan_id, config.target.base_url)
        return ScanSummary.from_result(pending)

    # --------------------------------------------------------------- running

    async def _run(self, managed: ManagedScan) -> None:
        managed.started = True
        try:
            if managed.cancel_requested:
                await self._finish_unstarted(
                    managed,
                    ScanStatus.CANCELLED,
                    self._unstarted_reason(),
                )
                return
            async with self._heartbeat(managed.scan_id), self._slots:
                if managed.cancel_requested:
                    await self._finish_unstarted(
                        managed, ScanStatus.CANCELLED, self._unstarted_reason()
                    )
                    return
                llm = await asyncio.to_thread(self._safe_llm, managed.config)
                engine = self._engine_factory(
                    managed.config,
                    store=self.store,
                    events=managed.events,
                    scan_id=managed.scan_id,
                    name=managed.name,
                    llm=llm,
                )
                managed.engine = engine
                if managed.cancel_requested:
                    engine.cancel()
                logger.info("scan %s started", managed.scan_id)
                result = await engine.run()
                logger.info(
                    "scan %s finished: %s", managed.scan_id, result.status.value
                )
                await self._reconcile(managed, result)
        except asyncio.CancelledError:
            if managed.engine is None:
                await self._finish_unstarted(
                    managed, ScanStatus.CANCELLED, self._unstarted_reason()
                )
                return
            raise
        except Exception as exc:
            logger.exception("scan %s crashed", managed.scan_id)
            await self._finish_unstarted(
                managed,
                ScanStatus.FAILED,
                f"internal error: {type(exc).__name__}: {exc}",
            )
        finally:
            self.store.unreserve(managed.scan_id)
            managed.done.set()
            if self._scans.get(managed.scan_id) is managed:
                del self._scans[managed.scan_id]

    @contextlib.asynccontextmanager
    async def _heartbeat(self, scan_id: str) -> AsyncIterator[None]:
        """Refresh a managed scan's owner file while it is queued or running.

        A scan can wait for a free slot longer than
        :data:`~chaos_kitten.engine.store.STALE_AFTER`; without heartbeats,
        another process sharing the data directory would settle it as
        ``incomplete`` (the engine heartbeats on its own once it runs).
        """

        async def beat() -> None:
            while True:
                await asyncio.sleep(self.heartbeat_interval)
                try:
                    await asyncio.to_thread(self.store.heartbeat, scan_id)
                except Exception as exc:  # a missed heartbeat is harmless
                    logger.debug("scan %s: heartbeat failed: %s", scan_id, exc)

        task = asyncio.ensure_future(beat())
        try:
            yield
        finally:
            task.cancel()

    async def _reconcile(self, managed: ManagedScan, result: ScanResult) -> None:
        """Make sure the run directory holds the engine's final result and events.

        The engine skips its final save when it is cancelled before its run
        directory was set up (a cancel that lands during setup), which would
        leave the reserved ``pending`` result and an event log without
        ``scan.finished`` behind. Persist both from what the engine returned
        and emitted, and release the scan.
        """
        if not result.status.is_terminal:  # pragma: no cover - engine contract
            return
        scan_id = managed.scan_id

        def settle() -> None:
            try:
                stored = self.store.load_result(scan_id)
            except ChaosKittenError:
                return  # deleted meanwhile
            if stored.status.is_terminal:
                return
            logger.warning(
                "scan %s ended %s before its result was saved; saving it now",
                scan_id,
                result.status.value,
            )
            self.store.save_result(result)
            persisted = self.store.load_events(scan_id, 0)
            last = max((event.seq for event in persisted), default=0)
            for event in managed.events.events(after=last):
                self.store.append_event(event)
            self.store.release(scan_id)

        try:
            await asyncio.to_thread(settle)
        except (OSError, ChaosKittenError) as exc:
            logger.error("could not save the final state of scan %s: %s", scan_id, exc)

    def _unstarted_reason(self) -> str:
        if self._closing:
            return "the server shut down before the scan started"
        return "the scan was cancelled before it started"

    def _safe_llm(self, config: ChaosKittenConfig) -> LLMAssistant | None:
        try:
            return self._llm_factory(config)
        except Exception as exc:
            logger.warning("AI assistant off: %s: %s", type(exc).__name__, exc)
            return None

    async def _finish_unstarted(
        self, managed: ManagedScan, status: ScanStatus, message: str
    ) -> None:
        """Settle a scan the engine never finished: save the result, emit ``scan.finished``."""
        scan_id = managed.scan_id
        try:
            result = await asyncio.to_thread(self.store.load_result, scan_id)
        except ChaosKittenError:
            return  # deleted meanwhile
        if not result.status.is_terminal:
            result = result.model_copy(
                update={
                    "status": status,
                    "finished_at": _utcnow(),
                    "errors": [*result.errors, message],
                }
            )
            try:
                await asyncio.to_thread(self.store.save_result, result)
            except (OSError, ChaosKittenError) as exc:
                logger.error("could not save scan %s: %s", scan_id, exc)
        await asyncio.to_thread(self.store.release, scan_id)
        bus = managed.events
        if not bus.finished and not bus.closed:
            top = result.max_severity()
            event = bus.emit_nowait(
                "scan.finished",
                {
                    "status": result.status.value,
                    "stats": result.stats.model_dump(mode="json"),
                    "findings": len(result.findings),
                    "max_severity": top.value if top else None,
                    "errors": result.errors[:5],
                },
            )
            try:
                await asyncio.to_thread(self.store.append_event, event)
            except (OSError, ChaosKittenError) as exc:
                logger.warning(
                    "could not persist the final event of %s: %s", scan_id, exc
                )

    # ------------------------------------------------------- cancel / delete

    async def cancel(self, scan_id: str) -> ScanSummary:
        """Ask a queued or running scan to stop.

        Raises:
            ApiError: ``404`` unknown scan; ``409`` already finished or run by
                another process.
        """
        managed = self._scans.get(scan_id)
        if managed is None:
            summary = await self._load_summary(scan_id)
            if summary.status.is_terminal:
                raise conflict(f"Scan {scan_id} is already {summary.status.value}.")
            raise conflict(
                f"Scan {scan_id} is run by another process (e.g. the CLI); stop it there."
            )
        self._request_cancel(managed)
        if managed.engine is None:
            try:
                await asyncio.wait_for(managed.done.wait(), CANCEL_WAIT)
            except asyncio.TimeoutError:  # pragma: no cover - defensive
                logger.warning("scan %s did not settle after cancel", scan_id)
        return await self._load_summary(scan_id)

    def _request_cancel(self, managed: ManagedScan) -> None:
        managed.cancel_requested = True
        if managed.engine is not None:
            managed.engine.cancel()
        elif managed.started and managed.task is not None and not managed.task.done():
            # Waiting for a slot (or building the AI assistant): interrupt it.
            # A task that has not started yet sees ``cancel_requested`` first.
            managed.task.cancel()

    async def delete(self, scan_id: str) -> None:
        """Stop the scan if it runs here, then delete its stored data.

        Raises:
            ApiError: ``404`` unknown scan; ``409`` the scan is run by another
                process or did not stop in time.
        """
        managed = self._scans.get(scan_id)
        if managed is not None:
            self._request_cancel(managed)
            try:
                await asyncio.wait_for(managed.done.wait(), DELETE_WAIT)
            except asyncio.TimeoutError as exc:
                raise conflict(
                    f"Scan {scan_id} is still stopping; try deleting it again in a moment."
                ) from exc
        else:
            summary = await self._load_summary(scan_id)
            if not summary.status.is_terminal:
                raise conflict(
                    f"Scan {scan_id} is run by another process (e.g. the CLI); "
                    "stop it there before deleting it."
                )
        deleted = await asyncio.to_thread(self.store.delete, scan_id)
        if not deleted:
            raise not_found(f"No scan with id {scan_id!r}.")
        logger.info("scan %s deleted", scan_id)

    async def _load_summary(self, scan_id: str) -> ScanSummary:
        try:
            return await asyncio.to_thread(self.store.load_summary, scan_id)
        except ScanNotFoundError as exc:
            raise not_found(f"No scan with id {scan_id!r}.") from exc

    # -------------------------------------------------------------- lifecycle

    async def shutdown(self, timeout: float = 30.0) -> None:
        """Cancel every queued and running scan and wait (up to ``timeout``) for them."""
        self._closing = True
        managed = list(self._scans.values())
        for item in managed:
            self._request_cancel(item)
        tasks = [m.task for m in managed if m.task is not None and not m.task.done()]
        if not tasks:
            return
        _done, pending = await asyncio.wait(tasks, timeout=max(timeout, 0.01))
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending, timeout=5.0)
            logger.warning("%d scan(s) did not stop in time", len(pending))


# ------------------------------------------------------------------ helpers


def _dump(model: Any) -> dict[str, Any]:
    if model is None:
        return {}
    data: dict[str, Any] = model.model_dump(exclude_none=True)
    return data


def _check_spec_url_scope(config: ChaosKittenConfig, url: str) -> None:
    """Refuse a spec URL the scan's scoped HTTP client would not be allowed to fetch.

    The engine downloads ``target.spec`` through the same scope rules as every
    other request, so a spec hosted elsewhere would only fail later, as a
    failed scan.
    """
    decision = ScopePolicy.from_config(config).check(url)
    if not decision.allowed:
        raise validation_error(
            f"The spec URL is outside the scan scope ({decision.reason}). Add its "
            "host to safety.allowed_domains, or paste/upload the spec instead.",
            loc=("body", "spec_url"),
        )


def request_overrides(request: ScanRequest, *, spec: str | None) -> dict[str, Any]:
    """The configuration sections a :class:`ScanRequest` sets (``None`` values omitted)."""
    target: dict[str, Any] = {"base_url": request.target}
    if spec:
        target["spec"] = spec
    if request.spec_format:
        target["spec_format"] = request.spec_format
    if request.graphql_endpoint:
        target["graphql_endpoint"] = request.graphql_endpoint
    if request.mcp_endpoints:
        target["mcp_endpoints"] = list(request.mcp_endpoints)
    if request.headers:
        target["headers"] = dict(request.headers)
    out: dict[str, Any] = {"target": target}
    scan = _dump(request.scan)
    if request.profiles is not None:
        scan["profiles"] = list(request.profiles)
    if request.exclude_profiles is not None:
        scan["exclude_profiles"] = list(request.exclude_profiles)
    if request.intensity is not None:
        scan["intensity"] = request.intensity
    if scan:
        out["scan"] = scan
    for section in ("safety", "executor", "llm"):
        dumped = _dump(getattr(request, section))
        if dumped:
            out[section] = dumped
    if request.auth is not None:
        out["auth"] = {
            "identities": {k: dict(v) for k, v in request.auth.identities.items()}
        }
    return out


_TARGET_FIELDS: Final = frozenset(
    {"spec", "spec_format", "graphql_endpoint", "mcp_endpoints", "headers"}
)


def _request_loc(item: dict[str, Any]) -> dict[str, Any]:
    """Map a config error location to the request body (``target.base_url`` → ``target``)."""
    loc = list(item.get("loc", []))
    if loc[:2] == ["target", "base_url"]:
        loc = ["target", *loc[2:]]
    elif loc[:1] == ["target"] and len(loc) > 1 and loc[1] in _TARGET_FIELDS:
        loc = loc[1:]
    return {**item, "loc": ["body", *loc]}


def _preview_details(details: Any) -> Any:
    """Scan-request error locations as preview fields (``target`` → ``base_url``)."""
    if not isinstance(details, list):
        return details
    out: list[Any] = []
    for item in details:
        if isinstance(item, dict) and isinstance(item.get("loc"), list):
            loc = list(item["loc"])
            if loc[:2] == ["body", "target"]:
                loc = ["body", "base_url", *loc[2:]]
            elif loc[:3] == ["body", "safety", "allowed_domains"]:
                loc = ["body", "allowed_domains", *loc[3:]]
            item = {**item, "loc": loc}
        out.append(item)
    return out


__all__ = [
    "CANCEL_WAIT",
    "DELETE_WAIT",
    "EngineFactory",
    "EngineLike",
    "LLMFactory",
    "ManagedScan",
    "ScanManager",
    "ServerRunStore",
    "default_llm_factory",
    "request_overrides",
    "scan_engine_factory",
]
