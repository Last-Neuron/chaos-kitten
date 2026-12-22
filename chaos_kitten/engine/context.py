"""Shared state of one running scan, handed to every engine phase.

:class:`EngineContext` is the only object a phase receives. It owns the
mutable scan state (surface, baselines, coverage, attack cases, findings) and
the instrumented :meth:`EngineContext.send`, which every request of the scan
goes through so that

* per-endpoint request counts (coverage) are recorded,
* passive checks inspect every response,
* budget / time-limit exhaustion is noticed and stops further work.

Findings enter through :meth:`EngineContext.add_finding`, which de-duplicates
them (:class:`~chaos_kitten.engine.findings.FindingSet`), streams them to the
run store and emits one ``finding`` event per new issue.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.detection.registry import passive_checks
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.findings import FindingSet
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import ErrorKind, Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import (
    EndpointCoverage,
    EventType,
    ScanEvent,
    ScanResult,
    UntestedCheck,
)
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.url_credentials import mask_url_credentials

if TYPE_CHECKING:
    from chaos_kitten.engine.store import RunStore
    from chaos_kitten.http.executor import HttpExecutor
    from chaos_kitten.http.mcp import McpSessions
    from chaos_kitten.llm.base import LLMAssistant

logger = logging.getLogger(__name__)

#: Minimum seconds between two ``phase.progress`` events of a phase (≤ 4/s).
PROGRESS_INTERVAL: Final = 0.25
#: Warnings / errors kept on the result (the rest are counted).
MAX_MESSAGES: Final = 200
#: Notes kept per endpoint coverage row (:meth:`EngineContext.note`).
MAX_COVERAGE_NOTES: Final = 20

LogLevel = Literal["debug", "info", "warning", "error"]


@dataclass
class CaseContext(CheckContext):
    """A per-attack-case :class:`CheckContext`.

    ``payload_cap`` overrides the intensity-based payload budget when the LLM
    appended extra payloads to the case's profile (so the extras are not cut
    off by :meth:`CheckContext.max_payloads`).
    """

    payload_cap: int | None = None

    def max_payloads(self) -> int:
        if self.payload_cap is not None:
            return self.payload_cap
        return super().max_payloads()


@dataclass
class EngineContext:
    """Everything a phase can read and change (see the module docstring).

    Attributes:
        config: the validated scan configuration.
        scan_id: id of this scan (directory name in the run store).
        result: the result being built; phases may append to ``warnings``.
        events: the scan's event bus.
        store: the run store (``None`` when the scan is not persisted).
        profiles: the effective attack profiles (destructive payloads removed
            unless ``safety.destructive_mode``).
        llm: the optional LLM assistant (``None`` = disabled).
        executor: the scan's HTTP executor (set once the session is open).
        surface: the discovered API (set by the discovery phase).
        endpoints: endpoints in scope, in spec order (set by discovery).
        skipped: endpoint key → why it is not tested.
        coverage: endpoint key → coverage record (every surface endpoint).
        base_requests: endpoint key → baseline request.
        baselines: endpoint key → benign exchange (default identity).
        focus: endpoint keys to test first (LLM goal focus).
        cases: the planned attack cases.
        findings: de-duplicated findings so far.
        case_timeout: seconds one attack case may take.
    """

    config: ChaosKittenConfig
    scan_id: str
    result: ScanResult
    events: EventBus
    store: RunStore | None = None
    profiles: list[AttackProfile] = field(default_factory=list)
    llm: LLMAssistant | None = None
    executor: HttpExecutor | None = None
    surface: ApiSurface | None = None
    check_ctx: CheckContext | None = None
    endpoints: list[Endpoint] = field(default_factory=list)
    skipped: dict[str, str] = field(default_factory=dict)
    coverage: dict[str, EndpointCoverage] = field(default_factory=dict)
    base_requests: dict[str, RequestSpec] = field(default_factory=dict)
    baselines: dict[str, Exchange] = field(default_factory=dict)
    focus: list[str] = field(default_factory=list)
    cases: list[AttackCase] = field(default_factory=list)
    findings: FindingSet = field(default_factory=FindingSet)
    case_timeout: float = 120.0
    clock: Callable[[], float] = time.monotonic
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    incomplete_reasons: list[str] = field(default_factory=list)
    _announced: set[str] = field(default_factory=set, repr=False)
    _endpoint_index: dict[str, Endpoint] = field(default_factory=dict, repr=False)
    _profile_index: dict[str, AttackProfile] = field(default_factory=dict, repr=False)
    _last_progress: dict[str, float] = field(default_factory=dict, repr=False)
    _passive_failures: set[str] = field(default_factory=set, repr=False)
    _finding_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    _answered: set[tuple[str, str]] = field(default_factory=set, repr=False)
    _budget_noted: bool = field(default=False, repr=False)
    _suppressed_messages: int = field(default=0, repr=False)

    def __post_init__(self) -> None:
        self._profile_index = {p.id: p for p in self.profiles}

    # ---------------------------------------------------------------- lookups

    @property
    def cancelled(self) -> bool:
        """Whether the scan was cancelled (phases should return promptly)."""
        return self.cancel_event.is_set()

    @property
    def min_confidence(self) -> Confidence:
        return Confidence(self.config.reporting.min_confidence)

    def set_surface(self, surface: ApiSurface) -> None:
        """Install the discovered surface (indexes endpoints by key)."""
        self.surface = surface
        self._endpoint_index = {}
        for endpoint in surface.endpoints:
            self._endpoint_index.setdefault(endpoint.key, endpoint)

    def set_profiles(self, profiles: Sequence[AttackProfile]) -> None:
        """Install the effective attack profiles (indexes them by id)."""
        self.profiles = list(profiles)
        self._profile_index = {p.id: p for p in self.profiles}

    def endpoint(self, key: str) -> Endpoint | None:
        """The surface endpoint with ``key`` (``"GET /users/{id}"``)."""
        return self._endpoint_index.get(key)

    def profile(self, profile_id: str) -> AttackProfile | None:
        return self._profile_index.get(profile_id)

    def profiles_for(self, check: str) -> list[AttackProfile]:
        """Effective profiles whose ``check`` is ``check`` (e.g. ``"race"``)."""
        return [p for p in self.profiles if p.check == check]

    def require_executor(self) -> HttpExecutor:
        if self.executor is None:
            raise RuntimeError("the HTTP executor is not open yet")
        return self.executor

    def require_surface(self) -> ApiSurface:
        if self.surface is None:
            raise RuntimeError("the API surface has not been discovered yet")
        return self.surface

    def require_check_ctx(self) -> CheckContext:
        if self.check_ctx is None:
            raise RuntimeError("the check context is created by the discovery phase")
        return self.check_ctx

    # ---------------------------------------------------------- stop signals

    def budget_stop_reason(self) -> str | None:
        """Why no more requests can be sent (request budget / time limit), if so."""
        executor = self.executor
        if executor is None:
            return None
        safety = executor.safety
        if safety.exhausted:
            return (
                f"request budget exhausted (safety.max_requests={safety.max_requests})"
            )
        decision = safety.check_time()
        if not decision.allowed:
            return f"time limit reached ({decision.reason})"
        return None

    def should_stop(self) -> bool:
        """True when the scan is cancelled or out of request budget / time."""
        if self.cancelled:
            return True
        reason = self.budget_stop_reason()
        if reason is not None:
            self._note_budget(reason)
            return True
        return False

    def _note_budget(self, reason: str) -> None:
        if not self._budget_noted:
            self._budget_noted = True
            self.mark_incomplete(reason)

    def mark_incomplete(self, reason: str) -> None:
        """Record why the scan cannot finish as ``COMPLETED``."""
        if reason not in self.incomplete_reasons:
            self.incomplete_reasons.append(reason)
            self.log("warning", reason)

    # ------------------------------------------------------------------ events

    async def emit(
        self, type: EventType, data: dict[str, Any] | None = None
    ) -> ScanEvent | None:
        """Emit an event on the scan's bus (``None`` if the bus was closed)."""
        return self.emit_nowait(type, data)

    def emit_nowait(
        self, type: EventType, data: dict[str, Any] | None = None
    ) -> ScanEvent | None:
        """Synchronous :meth:`emit`; returns ``None`` if the bus is closed."""
        try:
            return self.events.emit_nowait(type, data)
        except RuntimeError:  # bus closed by its owner: events are best effort
            logger.debug("event %s dropped: the event bus is closed", type)
            return None

    def log(self, level: LogLevel, message: str) -> None:
        """Log ``message`` and emit it as a ``log`` event (URL credentials masked)."""
        message = mask_url_credentials(message)
        logger.log(getattr(logging, level.upper()), "[%s] %s", self.scan_id, message)
        self.emit_nowait("log", {"level": level, "message": message})

    def warn(self, message: str) -> None:
        """Add a warning to the result (de-duplicated, capped) and log it."""
        message = mask_url_credentials(message)
        if message in self.result.warnings:
            return
        if len(self.result.warnings) >= MAX_MESSAGES:
            self._suppressed_messages += 1
            return
        self.result.warnings.append(message)
        self.log("warning", message)

    def note(self, key: str, text: str) -> None:
        """Attach a short note to an endpoint's coverage row (deduplicated, capped)."""
        record = self.coverage.get(key)
        if (
            record is None
            or text in record.notes
            or len(record.notes) >= MAX_COVERAGE_NOTES
        ):
            return
        record.notes.append(text)

    def set_untested(self, key: str, item: UntestedCheck) -> None:
        """Record that a check gave no answer on an endpoint, unless another
        phase already got one."""
        record = self.coverage.get(key)
        if record is None or (key, item.check) in self._answered:
            return
        record.untested = [u for u in record.untested if u.check != item.check]
        record.untested.append(item)

    def set_answered(self, key: str, check: str) -> None:
        """A phase got an answer for ``check`` on an endpoint."""
        self._answered.add((key, check))
        record = self.coverage.get(key)
        if record is not None:
            record.untested = [u for u in record.untested if u.check != check]

    def error(self, message: str) -> None:
        """Add an error to the result and log it (does not change the status)."""
        message = mask_url_credentials(message)
        if message not in self.result.errors:
            self.result.errors.append(message)
        self.log("error", message)

    def progress(
        self, phase: str, done: int, total: int, *, force: bool = False
    ) -> None:
        """Emit a throttled ``phase.progress`` event (always the final one)."""
        now = self.clock()
        last = self._last_progress.get(phase)
        if (
            not force
            and done < total
            and last is not None
            and now - last < PROGRESS_INTERVAL
        ):
            return
        self._last_progress[phase] = now
        requests = self.executor.stats.sent if self.executor is not None else 0
        self.emit_nowait(
            "phase.progress",
            {"phase": phase, "done": done, "total": total, "requests": requests},
        )

    # ---------------------------------------------------------------- requests

    @property
    def mcp(self) -> McpSessions | None:
        """The scan's MCP sessions (``None`` without MCP endpoints)."""
        return self.check_ctx.mcp if self.check_ctx is not None else None

    async def send(self, spec: RequestSpec) -> Exchange:
        """Send ``spec`` through the executor, record coverage and run passive checks.

        A request built for an MCP tool (tagged with
        :data:`~chaos_kitten.http.mcp.MCP_ENDPOINT_TAG`) goes through the MCP
        session of its identity — initialized on first use, with the
        ``Mcp-Session-Id`` / ``MCP-Protocol-Version`` headers and a fresh
        JSON-RPC id, re-initialized once if the session expired — whichever
        phase sends it. The executor's scope and safety gates apply unchanged.

        Never raises for network, scope or budget problems (see
        :meth:`HttpExecutor.send`); after cancellation it returns a
        ``cancelled`` exchange without sending anything.
        """
        if self.cancelled:
            return Exchange(
                spec=spec, error_kind=ErrorKind.CANCELLED, error="scan cancelled"
            )
        mcp = self.mcp
        if mcp is not None and mcp.handles(spec):
            return await mcp.route(spec, self._send_observed)
        return await self._send_observed(spec)

    async def _send_observed(self, spec: RequestSpec) -> Exchange:
        exchange = await self.require_executor().send(spec)
        await self.observe(exchange)
        return exchange

    async def send_burst(self, specs: Sequence[RequestSpec]) -> list[Exchange]:
        """Barrier-synchronised burst (race checks); instrumented like :meth:`send`.

        MCP tool calls get their session's headers and a fresh JSON-RPC id each
        (see :meth:`send`) before the burst is released.
        """
        if self.cancelled:
            return [
                Exchange(spec=s, error_kind=ErrorKind.CANCELLED, error="scan cancelled")
                for s in specs
            ]
        mcp = self.mcp
        if mcp is not None:
            specs = [await mcp.prepare(s) if mcp.handles(s) else s for s in specs]
        exchanges = await self.require_executor().send_burst(specs)
        for exchange in exchanges:
            await self.observe(exchange)
        return exchanges

    async def observe(self, exchange: Exchange) -> None:
        """Account for an exchange sent outside :meth:`send` (coverage + passive checks)."""
        key = exchange.spec.tags.get("endpoint")
        if key is not None and exchange.error_kind.was_sent:
            record = self.coverage.get(key)
            if record is not None:
                record.requests += 1
        if exchange.error_kind == ErrorKind.BUDGET_EXHAUSTED:
            self._note_budget(
                "request budget or time limit exhausted"
                + (f": {exchange.error}" if exchange.error else "")
            )
        if exchange.response is not None and self.config.scan.passive_checks:
            await self._inspect(exchange)

    async def _inspect(self, exchange: Exchange) -> None:
        ctx = self.check_ctx
        if ctx is None:
            return
        for check in passive_checks():
            try:
                found = check.inspect(exchange, ctx)
            except Exception as exc:  # a buggy passive check must not stop the scan
                if check.id not in self._passive_failures:
                    self._passive_failures.add(check.id)
                    self.warn(
                        f"passive check {check.id!r} failed: {type(exc).__name__}: {exc}"
                    )
                continue
            for finding in found:
                await self.add_finding(finding, passive=True)

    # ---------------------------------------------------------------- findings

    async def add_finding(self, finding: Finding, *, passive: bool = False) -> Finding:
        """Record ``finding`` (merged with an earlier one with the same id).

        MCP findings are located first (:meth:`locate_mcp`). Persists the
        finding to ``findings.jsonl`` and emits a ``finding`` event the first
        time an issue reaches ``reporting.min_confidence``. Returns the stored
        (possibly merged) finding.
        """
        finding = self.locate_mcp(finding, tool=not passive)
        before = self.findings.get(finding.id)
        stored, is_new = self.findings.add(finding)
        changed = is_new or before is None or stored != before
        if changed:
            await self._persist(stored)
        if (
            stored.id not in self._announced
            and stored.confidence.rank >= self.min_confidence.rank
        ):
            self._announced.add(stored.id)
            self.emit_nowait("finding", finding_event_data(stored))
        return stored

    def locate_mcp(self, finding: Finding, *, tool: bool = True) -> Finding:
        """``finding`` with the location of the MCP endpoint or tool it is about.

        Checks report MCP findings on the endpoint's URL path (``/mcp``). When
        the evidence was sent to one MCP server, the path becomes that server's
        endpoint exactly as configured (relative or absolute, so passive and
        active findings agree), and — with ``tool`` and evidence that called
        exactly one of its tools — the tool's location, ``/mcp#tool.<name>``:
        ``Finding.endpoint`` is then the tool's coverage key and two tools with
        the same argument name stay two findings. Findings about another path,
        already located (``#``), or whose evidence spans several MCP servers
        or tools keep their path. A fingerprint id is recomputed from the new
        path, so ids stay deterministic.
        """
        path = finding.path
        if not path or "#" in path or not self._endpoint_index:
            return finding
        located: dict[str, Endpoint] = {}
        for exchange in (*finding.evidence.exchanges, finding.evidence.baseline):
            key = exchange.spec.tags.get("endpoint") if exchange is not None else None
            endpoint = self.endpoint(key) if key else None
            if key and endpoint is not None and endpoint.mcp is not None:
                located.setdefault(key, endpoint)
        servers = {e.mcp.endpoint for e in located.values() if e.mcp is not None}
        if len(servers) != 1:
            return finding
        server = servers.pop()
        if path not in (server, *(e.path for e in located.values())):
            return finding  # about another path (a redirect target, a link, ...)
        target = server
        tools = [
            key
            for key, e in located.items()
            if e.mcp is not None and e.mcp.kind == "tool"
        ]
        if tool and len(tools) == 1:
            target = tools[0].split(" ", 1)[1]
        if target == path:
            return finding
        moved = finding.model_copy(update={"path": target})
        if finding.id == finding.fingerprint():
            moved = moved.model_copy(update={"id": moved.fingerprint()})
        return moved

    async def replace_finding(self, finding: Finding) -> None:
        """Replace the stored finding with the same id (e.g. after LLM triage)."""
        await self._persist(self.findings.replace(finding))

    async def _persist(self, finding: Finding) -> None:
        if self.store is None:
            return
        async with self._finding_lock:
            try:
                await asyncio.to_thread(
                    self.store.append_finding, self.scan_id, finding
                )
            except OSError as exc:  # disk problems must not stop the scan
                self.warn(f"could not persist a finding: {exc}")

    # -------------------------------------------------------------- utilities

    def case_context(
        self, case: AttackCase, *, payload_cap: int | None = None
    ) -> CaseContext:
        """A :class:`CheckContext` whose requests are tagged with ``case``."""
        base = self.require_check_ctx()

        def tag(spec: RequestSpec) -> RequestSpec:
            merged = {
                "endpoint": case.endpoint_key,
                **spec.tags,
                "case": case.id,
                "check": case.check,
            }
            if merged == spec.tags:
                return spec
            return spec.model_copy(update={"tags": merged})

        async def send(spec: RequestSpec) -> Exchange:
            return await self.send(tag(spec))

        async def burst(specs: Sequence[RequestSpec]) -> list[Exchange]:
            return await self.send_burst([tag(s) for s in specs])

        return CaseContext(
            config=base.config,
            surface=base.surface,
            send=send,
            intensity=base.intensity,
            identities=base.identities,
            baselines=base.baselines,
            send_burst=burst,
            log=base.log,
            credential_lookup=base.credential_lookup,
            mcp=base.mcp,
            note_hook=lambda text: self.note(case.endpoint_key, text),
            untested_hook=lambda item: self.set_untested(case.endpoint_key, item),
            payload_cap=payload_cap,
        )

    async def run_bounded(
        self,
        phase: str,
        items: Sequence[Any],
        worker: Callable[[Any], Awaitable[None]],
        *,
        concurrency: int | None = None,
        stop: Callable[[], bool] | None = None,
    ) -> int:
        """Run ``worker(item)`` for every item with bounded concurrency.

        Emits throttled progress for ``phase``. Stops scheduling new items
        when the scan is cancelled, out of budget, or ``stop()`` is true.
        ``worker`` must not raise (exceptions are logged and counted as done).
        Returns the number of items processed.
        """
        total = len(items)
        if total == 0:
            self.progress(phase, 0, 0, force=True)
            return 0
        limit = max(1, min(concurrency or self.config.executor.max_concurrency, total))
        iterator = iter(items)
        done = 0
        self.progress(phase, 0, total, force=True)

        async def lane() -> None:
            nonlocal done
            while True:
                if self.should_stop() or (stop is not None and stop()):
                    return
                try:
                    item = next(iterator)
                except StopIteration:
                    return
                try:
                    await worker(item)
                except Exception:  # pragma: no cover - workers handle their own errors
                    logger.exception("%s: worker failed", phase)
                done += 1
                self.progress(phase, done, total)

        await asyncio.gather(*(lane() for _ in range(limit)))
        self.progress(phase, done, total, force=True)
        return done


def finding_event_data(finding: Finding) -> dict[str, Any]:
    """The ``finding`` event payload: the finding without its exchanges."""
    return finding.model_dump(
        mode="json", exclude={"evidence": {"exchanges", "baseline"}}
    )


__all__ = [
    "MAX_MESSAGES",
    "PROGRESS_INTERVAL",
    "CaseContext",
    "EngineContext",
    "LogLevel",
    "finding_event_data",
]
