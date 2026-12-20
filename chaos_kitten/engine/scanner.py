"""The scan engine: runs the phases of one scan and produces a :class:`ScanResult`.

::

    engine = ScanEngine(config, store=RunStore(), events=EventBus())
    result = await engine.run()          # never raises for scan-level problems

Lifecycle:

1. **setup** — create the run directory (redacted ``config.json``,
   ``scan.json`` as ``RUNNING``), load the attack profiles, open the
   :class:`~chaos_kitten.http.HttpExecutor` (audit log in the run directory;
   logs in every identity — an :class:`~chaos_kitten.exceptions.AuthError`
   fails the scan with a clear message);
2. **phases** — discovery → baseline → planning → active → optional
   fuzz / stateful / race → LLM triage (:mod:`chaos_kitten.engine.phases`),
   with ``scan.json`` re-saved at every phase boundary;
3. **finalize** — de-duplicated findings filtered by
   ``reporting.min_confidence`` with curl PoCs, coverage, statistics and the
   final status:

   * ``COMPLETED`` — everything ran;
   * ``INCOMPLETE`` — the request budget or time limit ran out, or an
     optional phase failed (the reasons are in ``errors``);
   * ``FAILED`` — the scan could not run (spec, auth, unreachable target,
     nothing to test …; the reason is in ``errors``);
   * ``CANCELLED`` — :meth:`ScanEngine.cancel` was called (the partial
     result is consistent and saved).

Every finding is streamed as it is found (``findings.jsonl`` + a ``finding``
event); ``scan.finished`` is the last event.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from typing import Any, Final, cast

from chaos_kitten._version import __version__
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.events import EventBus, Unsubscribe
from chaos_kitten.engine.paths import is_valid_scan_id, new_scan_id
from chaos_kitten.engine.phases import (
    Phase,
    default_phases,
    is_critical,
    sends_requests,
)
from chaos_kitten.engine.store import HEARTBEAT_INTERVAL, RunStore, redact_config
from chaos_kitten.exceptions import AuthError, ChaosKittenError, ScanError, SpecError
from chaos_kitten.http.audit import AuditSink, JsonlAuditSink
from chaos_kitten.http.executor import HttpExecutor, Interceptor
from chaos_kitten.llm.base import LLMAssistant
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import (
    FAILURE_KINDS,
    EndpointCoverage,
    FailureKind,
    ScanEvent,
    ScanResult,
    ScanStats,
    ScanStatus,
)
from chaos_kitten.models.surface import ApiSurface
from chaos_kitten.profiles import load_profiles
from chaos_kitten.reporting.poc import finding_poc
from chaos_kitten.reporting.summary import filter_findings, sort_findings
from chaos_kitten.url_credentials import mask_url_credentials

logger = logging.getLogger(__name__)

#: ``executor_factory(config, *, audit=..., scan_id=...)`` → a (not yet opened) executor.
ExecutorFactory = Callable[..., HttpExecutor]

#: Seconds the engine waits for event subscribers to catch up at the end.
DRAIN_TIMEOUT: Final = 10.0
#: Minimum per-case timeout (seconds); the default is 4 × the request timeout.
MIN_CASE_TIMEOUT: Final = 120.0
#: Checks whose phases read their own profiles (never planned as cases).
PHASE_PROFILE_CHECKS: Final = {"fuzz": "fuzz", "race": "race"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def config_digest(config: ChaosKittenConfig) -> str:
    """Short SHA-256 of the redacted configuration (identifies equal scan setups)."""
    payload = json.dumps(redact_config(config), sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def failure_kind(exc: ChaosKittenError) -> FailureKind:
    """Classify the error that made a scan fail (``ScanResult.failure``).

    Authentication, spec and setup problems (configuration, profiles, data
    directory, a missing extra) are the user's to fix; a :class:`ScanError`
    carries its own classification, and an unclassified one is an internal
    error.
    """
    if isinstance(exc, AuthError):
        return "auth"
    if isinstance(exc, SpecError):
        return "spec"
    if isinstance(exc, ScanError):
        kind = exc.failure
        if kind in FAILURE_KINDS:
            return cast(FailureKind, kind)
        return "internal"
    return "config"


def _error_text(exc: ChaosKittenError) -> str:
    message = exc.message or type(exc).__name__
    return f"{message} ({exc.hint})" if exc.hint else message


def effective_profiles(
    profiles: Sequence[AttackProfile], config: ChaosKittenConfig
) -> list[AttackProfile]:
    """Profiles as the checks see them: destructive payloads removed unless allowed."""
    if config.safety.destructive_mode:
        return list(profiles)
    out: list[AttackProfile] = []
    for profile in profiles:
        if any(p.destructive for p in profile.payloads):
            safe = [p for p in profile.payloads if not p.destructive]
            profile = profile.model_copy(update={"payloads": safe})
        out.append(profile)
    return out


def load_scan_profiles(config: ChaosKittenConfig) -> list[AttackProfile]:
    """Load the profiles selected by ``config.scan`` (blocking; run in a thread).

    The phase profiles of enabled optional phases (``fuzz``, ``race``) are
    added even though they are not enabled by default, unless excluded.
    """
    scan = config.scan
    profiles = load_profiles(
        extra_dirs=list(scan.profile_dirs),
        include=list(scan.profiles),
        exclude=list(scan.exclude_profiles),
    )
    present = {p.check for p in profiles}
    ids = {p.id for p in profiles}
    for flag, check in PHASE_PROFILE_CHECKS.items():
        if not getattr(scan, flag, False) or check in present:
            continue
        extra = load_profiles(
            extra_dirs=list(scan.profile_dirs),
            include=[check],
            exclude=list(scan.exclude_profiles),
        )
        for profile in extra:
            if profile.check == check and profile.id not in ids:
                profiles.append(profile)
                ids.add(profile.id)
    return sorted(profiles, key=lambda p: p.id)


class ScanEngine:
    """Run one scan (see the module docstring).

    Args:
        config: the validated configuration.
        store: where the scan is persisted; ``None`` uses
            ``RunStore()`` (the default data directory) unless ``persist`` is
            false.
        events: the event bus to emit on (a new one by default).
        executor_factory: builds the HTTP executor
            (``factory(config, audit=..., scan_id=...)``); tests inject one
            with an ``httpx.MockTransport``.
        llm: the optional LLM assistant (``None`` = no LLM features).
        scan_id: the scan id (generated by default).
        interceptor: request hook for interactive mode (``scan.interactive``).
        surface: an already-loaded API surface (skips spec loading).
        profiles: the attack profiles to use (default: loaded from
            ``config.scan``).
        name: a display name for the scan.
        phases: the phases to run (default: :func:`default_phases`).
        case_timeout: seconds one attack case may take (default: four times
            the request timeout, at least two minutes).
        persist: write the scan to ``store`` (``False`` keeps it in memory).
        clock: monotonic clock (tests).
    """

    def __init__(
        self,
        config: ChaosKittenConfig,
        *,
        store: RunStore | None = None,
        events: EventBus | None = None,
        executor_factory: ExecutorFactory | None = None,
        llm: LLMAssistant | None = None,
        scan_id: str | None = None,
        interceptor: Interceptor | None = None,
        surface: ApiSurface | None = None,
        profiles: Sequence[AttackProfile] | None = None,
        name: str | None = None,
        phases: Sequence[Phase] | None = None,
        case_timeout: float | None = None,
        persist: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        scan_id = scan_id or new_scan_id()
        if not is_valid_scan_id(scan_id):
            raise ValueError(f"invalid scan id {scan_id!r}")
        self.config = config
        self.scan_id = scan_id
        self.name = name
        if events is not None and events.scan_id and events.scan_id != scan_id:
            raise ValueError(
                f"the event bus belongs to scan {events.scan_id!r}, not {scan_id!r}"
            )
        self.store: RunStore | None = (store or RunStore()) if persist else None
        self.events = events if events is not None else EventBus(scan_id)
        self.events.scan_id = scan_id
        self.llm = llm
        self._executor_factory = executor_factory
        self._interceptor = interceptor
        self._surface = surface
        self._profiles = list(profiles) if profiles is not None else None
        self._phases = list(phases) if phases is not None else None
        timeout = config.executor.timeout.total or 30.0
        self.case_timeout = (
            case_timeout
            if case_timeout is not None
            else max(MIN_CASE_TIMEOUT, 4 * timeout)
        )
        self._clock = clock
        self._ctx: EngineContext | None = None
        self._task: asyncio.Task[ScanResult] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._started = False
        #: ``True`` once the pipeline task runs inside its ``try`` block: a
        #: ``Task.cancel()`` before that would skip every handler.
        self._pipeline_entered = False
        self._cancel_requested = False
        self._finalizing = False
        self._failed = False
        self._result: ScanResult | None = None
        self._started_at = 0.0
        self._created = False
        self._unsubscribe_persist: Unsubscribe | None = None
        self._heartbeat_task: asyncio.Future[None] | None = None
        #: Seconds between two heartbeats of the run directory's owner file.
        self.heartbeat_interval = HEARTBEAT_INTERVAL

    # ---------------------------------------------------------------- public

    @property
    def result(self) -> ScanResult | None:
        """The final result once :meth:`run` returned, else ``None``."""
        return self._result

    @property
    def context(self) -> EngineContext | None:
        """The live engine context while the scan runs (diagnostics, tests)."""
        return self._ctx

    @property
    def cancel_requested(self) -> bool:
        return self._cancel_requested

    async def run(self) -> ScanResult:
        """Run the scan to the end and return its result.

        Never raises for scan-level problems (they end in a ``FAILED`` /
        ``INCOMPLETE`` result), nor for :meth:`cancel`, however early it is
        called: the result is then ``CANCELLED``. If the *calling task* is
        cancelled, the partial result is still saved before
        :class:`asyncio.CancelledError` propagates.

        Raises:
            RuntimeError: if called more than once.
        """
        if self._started:
            raise RuntimeError("ScanEngine.run() can only be called once")
        self._started = True
        self._loop = asyncio.get_running_loop()
        self._task = asyncio.ensure_future(self._pipeline())
        return await self._task

    def cancel(self) -> None:
        """Stop the scan as soon as possible (idempotent, thread-safe).

        :meth:`run` then returns a ``CANCELLED`` result holding everything
        found so far. Calling it before :meth:`run` makes the scan end
        immediately after setup.
        """
        if self._cancel_requested:
            return
        self._cancel_requested = True
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            self._do_cancel()
        else:
            try:
                loop.call_soon_threadsafe(self._do_cancel)
            except RuntimeError:  # the loop closed meanwhile: nothing left to cancel
                pass

    def _do_cancel(self) -> None:
        if self._ctx is not None:
            self._ctx.cancel_event.set()
        task = self._task
        # A task cancelled before its first step never enters the pipeline's
        # ``try`` and would raise CancelledError out of run() with nothing
        # saved; the pipeline checks ``_cancel_requested`` after setup instead.
        if (
            task is not None
            and self._pipeline_entered
            and not task.done()
            and not self._finalizing
        ):
            task.cancel()

    # -------------------------------------------------------------- pipeline

    def _new_context(self) -> EngineContext:
        result = ScanResult(
            id=self.scan_id,
            name=self.name,
            status=ScanStatus.RUNNING,
            target=self.config.target.base_url,
            spec_source=self.config.target.spec,
            started_at=_utcnow(),
            tool_version=__version__,
            config_digest=config_digest(self.config),
        )
        return EngineContext(
            config=self.config,
            scan_id=self.scan_id,
            result=result,
            events=self.events,
            store=self.store,
            llm=self.llm,
            surface=self._surface,
            case_timeout=self.case_timeout,
            clock=self._clock,
        )

    async def _pipeline(self) -> ScanResult:
        self._started_at = self._clock()
        ctx = self._ctx = self._new_context()
        # No await between here and the ``try``: from now on a cancel lands in
        # the handlers below.
        self._pipeline_entered = True
        try:
            await self._setup(ctx)
            if self._cancel_requested:
                ctx.cancel_event.set()
            else:
                await self._execute(ctx)
        except asyncio.CancelledError:
            ctx.cancel_event.set()
            if not self._cancel_requested:  # the caller's task was cancelled
                self._cancel_requested = True
                await self._finalize(ctx)
                raise
            task = asyncio.current_task()
            uncancel = getattr(task, "uncancel", None)
            if callable(uncancel):  # Python ≥ 3.11: we handled this cancellation
                uncancel()
        except ChaosKittenError as exc:
            self._fail(ctx, exc)
        except Exception as exc:  # a bug: report it instead of crashing the caller
            logger.exception("scan %s failed with an internal error", self.scan_id)
            self._fail(ctx, ScanError(f"internal error: {type(exc).__name__}: {exc}"))
        return await self._finalize(ctx)

    def _fail(self, ctx: EngineContext, exc: ChaosKittenError) -> None:
        self._failed = True
        if isinstance(exc, AuthError):
            message = f"authentication failed: {_error_text(exc)}"
        else:
            message = _error_text(exc)
        ctx.result.failure = failure_kind(exc)
        ctx.error(message)

    async def _setup(self, ctx: EngineContext) -> None:
        store = self.store
        if store is not None:
            creating = asyncio.ensure_future(
                asyncio.to_thread(
                    store.create, self.scan_id, self.config, result=ctx.result
                )
            )
            try:
                await asyncio.shield(creating)
            except asyncio.CancelledError:
                # A cancel arrived while the worker thread was creating the run
                # directory. The thread finishes regardless, so wait for it and
                # record whether the directory exists: _finalize must still save
                # the CANCELLED result, persist its events and release the
                # owner file.
                await asyncio.wait({creating})
                self._created = not creating.cancelled() and (
                    creating.exception() is None
                )
                if self._created:
                    self._persist_events(store)
                raise
            self._created = True
            self._persist_events(store)
            self._heartbeat_task = asyncio.ensure_future(self._heartbeat(store))
        profiles = self._profiles
        if profiles is None:
            profiles = await asyncio.to_thread(load_scan_profiles, self.config)
        ctx.set_profiles(effective_profiles(profiles, self.config))
        ctx.result.profiles = [p.id for p in ctx.profiles]
        await ctx.emit(
            "scan.started",
            {
                "target": mask_url_credentials(self.config.target.base_url),
                "name": self.name,
                "spec": (
                    mask_url_credentials(self.config.target.spec)
                    if self.config.target.spec
                    else None
                ),
                "endpoints": 0,
                "profiles": ctx.result.profiles,
                "dry_run": self.config.safety.dry_run,
            },
        )
        if self.config.scan.interactive and self._interceptor is None:
            ctx.warn(
                "interactive mode needs a request interceptor; running non-interactively"
            )
        if self.config.scan.goal and self.llm is None:
            ctx.log("info", "scan.goal is ignored: no LLM assistant is configured")

    def _persist_events(self, store: RunStore) -> None:
        """Append every event of this scan to its ``events.jsonl``."""

        async def persist(event: ScanEvent) -> None:
            try:
                await asyncio.to_thread(store.append_event, event)
            except Exception as exc:  # never let persistence break the scan
                logger.warning("could not persist event %s: %s", event.seq, exc)

        self._unsubscribe_persist = self.events.subscribe(persist)

    async def _heartbeat(self, store: RunStore) -> None:
        """Refresh the owner file while the scan runs (see :meth:`RunStore.is_live`)."""
        while True:
            await asyncio.sleep(self.heartbeat_interval)
            try:
                await asyncio.to_thread(store.heartbeat, self.scan_id)
            except Exception as exc:  # a missed heartbeat must not stop the scan
                logger.debug("scan %s: heartbeat failed: %s", self.scan_id, exc)

    async def _stop_heartbeat(self) -> None:
        task, self._heartbeat_task = self._heartbeat_task, None
        if task is None:
            return
        task.cancel()
        await asyncio.wait({task})

    def _make_executor(self) -> HttpExecutor:
        audit: AuditSink | None = None
        if self.store is not None:
            audit = JsonlAuditSink(self.store.audit_path(self.scan_id))
        if self._executor_factory is not None:
            return self._executor_factory(
                self.config, audit=audit, scan_id=self.scan_id
            )
        return HttpExecutor(self.config, audit=audit, scan_id=self.scan_id)

    async def _execute(self, ctx: EngineContext) -> None:
        executor = self._make_executor()
        if self._interceptor is not None:
            executor.set_interceptor(self._interceptor)
        async with executor:
            ctx.executor = executor
            for phase in self._phases if self._phases is not None else default_phases():
                if ctx.cancelled:
                    break
                if not phase.enabled(self.config):
                    continue
                if sends_requests(phase) and ctx.should_stop():
                    if ctx.cancelled:
                        break
                    ctx.log(
                        "info", f"phase {phase.name} skipped: the scan is out of budget"
                    )
                    continue
                await self._run_phase(ctx, phase)
                if ctx.cancelled:
                    break
                await self._checkpoint(ctx)

    async def _run_phase(self, ctx: EngineContext, phase: Phase) -> None:
        started = self._clock()
        await ctx.emit("phase.started", {"phase": phase.name})
        data: dict[str, Any] = {"phase": phase.name}
        try:
            await phase.run(ctx)
        except asyncio.CancelledError:
            data.update(duration_s=round(self._clock() - started, 3), cancelled=True)
            ctx.emit_nowait("phase.finished", data)
            raise
        except ChaosKittenError as exc:
            data.update(
                duration_s=round(self._clock() - started, 3), error=_error_text(exc)
            )
            ctx.emit_nowait("phase.finished", data)
            if is_critical(phase):
                raise
            ctx.mark_incomplete(f"the {phase.name} phase failed: {_error_text(exc)}")
            return
        except Exception as exc:
            logger.exception("phase %s failed", phase.name)
            text = (
                f"internal error in the {phase.name} phase: {type(exc).__name__}: {exc}"
            )
            data.update(duration_s=round(self._clock() - started, 3), error=text)
            ctx.emit_nowait("phase.finished", data)
            if is_critical(phase):
                raise ScanError(text) from exc
            ctx.mark_incomplete(text)
            return
        data["duration_s"] = round(self._clock() - started, 3)
        if phase.name == "discovery":
            data["endpoints"] = len(ctx.endpoints)
            data["skipped"] = len(ctx.skipped)
        elif phase.name == "planning":
            data["attack_cases"] = len(ctx.cases)
        await ctx.emit("phase.finished", data)

    # -------------------------------------------------------------- results

    def _status(self, ctx: EngineContext) -> ScanStatus:
        if self._failed:
            return ScanStatus.FAILED
        if ctx.cancelled or self._cancel_requested:
            return ScanStatus.CANCELLED
        if ctx.incomplete_reasons:
            return ScanStatus.INCOMPLETE
        return ScanStatus.COMPLETED

    def _final_findings(self, ctx: EngineContext, *, with_poc: bool) -> list[Finding]:
        findings = sort_findings(
            filter_findings(ctx.findings.values(), self.config.reporting.min_confidence)
        )
        if not (with_poc and self.config.reporting.include_poc):
            return findings
        out: list[Finding] = []
        for finding in findings:
            if not finding.poc:
                try:
                    poc = finding_poc(finding, base_url=self.config.target.base_url)
                except Exception as exc:  # a PoC is a convenience: never fail on it
                    logger.debug("no PoC for %s: %s", finding.id, exc)
                    poc = None
                if poc:
                    finding = finding.model_copy(update={"poc": poc})
            out.append(finding)
        return out

    def _coverage(
        self, ctx: EngineContext, findings: Sequence[Finding]
    ) -> list[EndpointCoverage]:
        per_endpoint: dict[str, int] = {}
        for finding in findings:
            if finding.method and finding.path:
                key = f"{finding.method.upper()} {finding.path}"
                per_endpoint[key] = per_endpoint.get(key, 0) + 1
        out: list[EndpointCoverage] = []
        for key, record in ctx.coverage.items():
            copy = record.model_copy()
            copy.findings = per_endpoint.get(key, 0)
            if copy.skipped_reason is None and key in ctx.skipped:
                copy.skipped_reason = ctx.skipped[key]
            out.append(copy)
        return out

    def _stats(self, ctx: EngineContext, findings: Sequence[Finding]) -> ScanStats:
        stats = ScanStats(
            endpoints=len([e for e in ctx.endpoints if e.key not in ctx.skipped]),
            attack_cases=len(ctx.cases),
            findings=len(findings),
            duration_s=round(max(0.0, self._clock() - self._started_at), 3),
        )
        for finding in findings:
            stats.by_severity[finding.severity.value] = (
                stats.by_severity.get(finding.severity.value, 0) + 1
            )
        if ctx.executor is not None:
            executor_stats = ctx.executor.stats
            stats.requests_sent = executor_stats.sent
            # A dry run blocks every request by design (``safety.dry_run``):
            # they are planned and audited, never sent.
            stats.requests_blocked = executor_stats.blocked + executor_stats.dry_run
            stats.requests_failed = executor_stats.failed
        return stats

    def _snapshot(
        self, ctx: EngineContext, status: ScanStatus, *, final: bool
    ) -> ScanResult:
        findings = self._final_findings(ctx, with_poc=final)
        result = ctx.result.model_copy(deep=False)
        result.status = status
        result.findings = findings
        result.coverage = self._coverage(ctx, findings)
        result.stats = self._stats(ctx, findings)
        result.errors = list(ctx.result.errors)
        result.warnings = list(ctx.result.warnings)
        if final:
            result.finished_at = _utcnow()
            if status in (ScanStatus.INCOMPLETE, ScanStatus.CANCELLED):
                result.errors.extend(
                    r for r in ctx.incomplete_reasons if r not in result.errors
                )
        return result

    async def _checkpoint(self, ctx: EngineContext) -> None:
        if self.store is None or not self._created:
            return
        snapshot = self._snapshot(ctx, ScanStatus.RUNNING, final=False)
        try:
            await asyncio.to_thread(self.store.save_result, snapshot)
        except Exception as exc:  # persistence problems must not stop the scan
            ctx.warn(f"could not save the scan state: {exc}")

    async def _finalize(self, ctx: EngineContext) -> ScanResult:
        self._finalizing = True
        await self._stop_heartbeat()
        status = self._status(ctx)
        if status is ScanStatus.CANCELLED:
            ctx.log("warning", "the scan was cancelled; the result is partial")
        result = self._snapshot(ctx, status, final=True)
        self._result = result
        if self.store is not None and self._created:
            try:
                await asyncio.to_thread(self.store.save_result, result)
            except Exception as exc:
                logger.error("could not save scan %s: %s", self.scan_id, exc)
                result.errors.append(f"could not save the scan: {exc}")
        await ctx.emit(
            "scan.finished",
            {
                "status": result.status.value,
                "stats": result.stats.model_dump(mode="json"),
                "findings": len(result.findings),
                "max_severity": (top.value if (top := result.max_severity()) else None),
                "errors": result.errors[:5],
            },
        )
        if not await self.events.drain(DRAIN_TIMEOUT):
            logger.warning(
                "event subscribers did not catch up within %ss", DRAIN_TIMEOUT
            )
        unsubscribe, self._unsubscribe_persist = self._unsubscribe_persist, None
        if unsubscribe is not None:
            unsubscribe()
        if self.store is not None and self._created:
            await asyncio.to_thread(self.store.release, self.scan_id)
        return result


__all__ = [
    "DRAIN_TIMEOUT",
    "ExecutorFactory",
    "ScanEngine",
    "config_digest",
    "effective_profiles",
    "load_scan_profiles",
]
