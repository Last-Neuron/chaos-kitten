"""ScanEngine: phases, statuses, persistence and events against a fake API."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest

from chaos_kitten.engine import EventBus, RunStore, ScanEngine
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.phases import (
    ActivePhase,
    BaselinePhase,
    DiscoveryPhase,
    PlanningPhase,
    TriagePhase,
)
from chaos_kitten.engine.phases.discovery import NO_SPEC_MESSAGE, candidate_spec_urls
from chaos_kitten.engine.store import OWNER_FILE
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.scan import ScanEvent, ScanStatus
from chaos_kitten.profiles import load_profiles
from tests.engine._support import (
    SPEC,
    TARGET,
    TOKEN,
    FakeApi,
    factory_for,
    json_response,
    make_config,
    write_spec,
)

SQLI_ONLY = {"profiles": ["sqli"]}


def _bearer() -> dict[str, Any]:
    return {"identities": {"default": {"type": "bearer", "token": TOKEN}}}


def _engine(
    tmp_path: Path,
    api: FakeApi,
    *,
    store: RunStore | None = None,
    events: EventBus | None = None,
    **over: Any,
) -> tuple[ScanEngine, RunStore]:
    spec = write_spec(tmp_path)
    config_over: dict[str, Any] = {"target": {"base_url": TARGET, "spec": spec}}
    engine_kwargs = {k: over.pop(k) for k in list(over) if k in _ENGINE_KWARGS}
    if "assistant" in engine_kwargs:
        engine_kwargs["llm"] = engine_kwargs.pop("assistant")
    for key, value in over.items():
        config_over[key] = value
    config = make_config(**config_over)
    store = store or RunStore(tmp_path / "data")
    engine = ScanEngine(
        config,
        store=store,
        events=events,
        executor_factory=factory_for(api),
        **engine_kwargs,
    )
    return engine, store


_ENGINE_KWARGS = {
    "assistant",
    "phases",
    "profiles",
    "surface",
    "interceptor",
    "name",
    "case_timeout",
}


# ----------------------------------------------------------------- happy path


async def test_full_scan_finds_the_injection_and_persists_everything(
    tmp_path: Path,
) -> None:
    api = FakeApi()
    bus = EventBus()
    seen: list[ScanEvent] = []
    bus.subscribe(seen.append)
    engine, store = _engine(tmp_path, api, events=bus, auth=_bearer(), name="nightly")

    result = await engine.run()

    assert result.status is ScanStatus.COMPLETED, result.errors
    assert result.name == "nightly"
    assert result.api_title == "Kitten Test API"
    assert result.tool_version and len(result.config_digest) == 16
    sqli = [f for f in result.findings if f.rule_id.startswith("sqli")]
    assert len(sqli) == 1
    finding = sqli[0]
    assert (finding.method, finding.path, finding.parameter) == ("GET", "/items", "q")
    assert finding.location is ParamLocation.QUERY
    assert finding.profile_id == "sqli"
    assert finding.poc and finding.poc.startswith("curl ")
    assert TOKEN not in finding.poc
    assert 1 <= len(finding.evidence.exchanges) <= 3

    # coverage: every endpoint, DELETE skipped (non-destructive scan)
    coverage = {c.key: c for c in result.coverage}
    assert set(coverage) == {
        "GET /health",
        "GET /items",
        "DELETE /items/{item_id}",
        "GET /me",
    }
    assert coverage["DELETE /items/{item_id}"].skipped_reason
    assert "destructive" in (coverage["DELETE /items/{item_id}"].skipped_reason or "")
    assert coverage["GET /items"].requests > 1
    assert coverage["GET /items"].attack_cases > 0
    assert coverage["GET /items"].findings >= 1
    assert coverage["GET /me"].requires_auth
    assert not any(r.method == "DELETE" for r in api.requests)

    stats = result.stats
    assert stats.endpoints == 3
    assert stats.attack_cases == len(engine.context.cases) if engine.context else False
    assert stats.requests_sent == len(api.requests)
    assert stats.findings == len(result.findings)
    assert sum(stats.by_severity.values()) == len(result.findings)
    assert result.finished_at is not None and result.finished_at >= result.started_at

    # events: monotonic, lifecycle order, findings announced once
    assert [e.seq for e in seen] == list(range(1, len(seen) + 1))
    assert seen[0].type == "scan.started" and seen[-1].type == "scan.finished"
    assert seen[-1].data["status"] == "completed"
    started = [e.data["phase"] for e in seen if e.type == "phase.started"]
    finished = [e.data["phase"] for e in seen if e.type == "phase.finished"]
    assert (
        started == finished == ["discovery", "baseline", "planning", "active", "triage"]
    )
    announced = [e.data["id"] for e in seen if e.type == "finding"]
    assert len(announced) == len(set(announced))
    assert {f.id for f in result.findings} <= set(announced)
    finding_event = next(
        e for e in seen if e.type == "finding" and e.data["id"] == finding.id
    )
    assert "exchanges" not in finding_event.data["evidence"]

    # store: result, summary, events, findings, audit, redacted config; owner released
    directory = store.path(result.id)
    stored = store.load_result(result.id)
    assert stored.status is ScanStatus.COMPLETED
    assert [f.id for f in stored.findings] == [f.id for f in result.findings]
    assert [e.seq for e in store.load_events(result.id)] == [e.seq for e in seen]
    assert {f.id for f in store.load_findings(result.id)} >= {
        f.id for f in result.findings
    }
    assert store.list_scans()[0].id == result.id
    assert not (directory / OWNER_FILE).exists()
    config_text = store.config_path(result.id).read_text(encoding="utf-8")
    assert TOKEN not in config_text
    audit = store.audit_path(result.id).read_text(encoding="utf-8")
    assert len(audit.splitlines()) == len(api.requests)
    assert TOKEN not in audit
    if os.name == "posix":
        assert (directory.stat().st_mode & 0o777) == 0o700


async def test_scan_without_persistence_writes_nothing(tmp_path: Path) -> None:
    spec = write_spec(tmp_path)
    config = make_config(target={"base_url": TARGET, "spec": spec}, scan=SQLI_ONLY)
    engine = ScanEngine(
        config,
        executor_factory=factory_for(FakeApi()),
        persist=False,
        store=RunStore(tmp_path / "data"),
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert engine.store is None
    assert not (tmp_path / "data").exists()
    assert engine.result is result


async def test_run_can_only_be_called_once(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path, FakeApi(), scan=SQLI_ONLY)
    await engine.run()
    with pytest.raises(RuntimeError, match="once"):
        await engine.run()


def test_invalid_scan_id_is_rejected() -> None:
    with pytest.raises(ValueError):
        ScanEngine(make_config(), scan_id="../escape", persist=False)


def test_event_bus_of_another_scan_is_rejected() -> None:
    with pytest.raises(ValueError, match="belongs to scan"):
        ScanEngine(
            make_config(), scan_id="mine", events=EventBus("theirs"), persist=False
        )
    bus = EventBus()
    engine = ScanEngine(make_config(), scan_id="mine", events=bus, persist=False)
    assert bus.scan_id == "mine" and engine.events is bus


# ---------------------------------------------------------------- discovery


async def test_discovery_probes_well_known_spec_locations(tmp_path: Path) -> None:
    api = FakeApi(serve_spec_at="/v3/api-docs")
    config = make_config(scan=SQLI_ONLY)
    engine = ScanEngine(
        config, store=RunStore(tmp_path / "data"), executor_factory=factory_for(api)
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED, result.errors
    assert result.spec_source == f"{TARGET}/v3/api-docs"
    probed = api.paths()
    assert probed[: probed.index("/v3/api-docs") + 1] == [
        "/openapi.json",
        "/openapi.yaml",
        "/swagger.json",
        "/v3/api-docs",
    ]
    assert any(f.rule_id.startswith("sqli") for f in result.findings)


async def test_no_spec_anywhere_fails_with_a_clear_message(tmp_path: Path) -> None:
    api = FakeApi(serve_spec_at=None)
    engine = ScanEngine(
        make_config(),
        store=RunStore(tmp_path / "data"),
        executor_factory=factory_for(api),
    )
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.errors and NO_SPEC_MESSAGE in result.errors[0]
    assert result.failure == "spec"
    assert "/openapi.json" in result.errors[0]  # the hint lists what was tried
    assert result.findings == []
    assert len(api.requests) == len(candidate_spec_urls(TARGET))


def test_candidate_spec_urls_include_base_path_and_origin() -> None:
    urls = candidate_spec_urls("http://api.test/v2")
    assert urls[0] == "http://api.test/v2/openapi.json"
    assert "http://api.test/openapi.json" in urls
    assert len(urls) == len(set(urls))
    assert candidate_spec_urls("http://api.test")[0] == "http://api.test/openapi.json"


async def test_missing_spec_file_fails(tmp_path: Path) -> None:
    config = make_config(
        target={"base_url": TARGET, "spec": str(tmp_path / "nope.yaml")}
    )
    engine = ScanEngine(
        config,
        store=RunStore(tmp_path / "data"),
        executor_factory=factory_for(FakeApi()),
    )
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "spec"
    assert "nope.yaml" in result.errors[0]


async def test_spec_without_endpoints_fails(tmp_path: Path) -> None:
    spec = write_spec(
        tmp_path,
        {"openapi": "3.0.3", "info": {"title": "t", "version": "1"}, "paths": {}},
    )
    config = make_config(target={"base_url": TARGET, "spec": spec})
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(FakeApi()))
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "no_endpoints"
    assert "no endpoints" in result.errors[0]


async def test_no_endpoint_left_after_filters_fails(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path, FakeApi(), scan={"include_endpoints": ["/nothing/*"]})
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "no_endpoints"
    assert "no endpoint left to test" in result.errors[0]
    assert all(c.skipped_reason for c in result.coverage)


async def test_graphql_introspection_without_spec(tmp_path: Path) -> None:
    introspection = json.loads(
        (
            Path(__file__).parents[1] / "fixtures" / "specs" / "introspection.json"
        ).read_text()
    )

    async def hook(request: httpx.Request) -> httpx.Response | None:
        if request.url.path == "/graphql":
            body = json.loads(request.content or b"{}")
            if "__schema" in str(body.get("query", "")):
                return json_response(introspection)
            return json_response({"data": None, "errors": [{"message": "nope"}]})
        return None

    api = FakeApi(hook=hook)
    config = make_config(
        target={"base_url": TARGET, "graphql_endpoint": "/graphql"}, scan=SQLI_ONLY
    )
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(api))
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED, result.errors
    assert result.spec_source == "introspection:/graphql"
    assert result.coverage and all(
        c.key.startswith("POST /graphql#") for c in result.coverage
    )


async def test_graphql_introspection_failure_fails_the_scan(tmp_path: Path) -> None:
    config = make_config(target={"base_url": TARGET, "graphql_endpoint": "/graphql"})
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(FakeApi()))
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "spec"
    assert "introspection" in result.errors[0]


async def test_graphql_introspection_failure_is_a_warning_next_to_a_spec(
    tmp_path: Path,
) -> None:
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        target={
            "base_url": TARGET,
            "spec": write_spec(tmp_path),
            "graphql_endpoint": "/graphql",
        },
        scan=SQLI_ONLY,
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert any("GraphQL introspection skipped" in w for w in result.warnings)


async def test_injected_surface_and_profiles_skip_loading(tmp_path: Path) -> None:
    from chaos_kitten.ingest import load_api_surface

    surface = await load_api_surface(write_spec(tmp_path), base_url=TARGET)
    sqli = [p for p in load_profiles() if p.id == "sqli"]
    config = make_config()  # no spec configured at all
    engine = ScanEngine(
        config,
        persist=False,
        executor_factory=factory_for(FakeApi()),
        surface=surface,
        profiles=sqli,
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert result.profiles == ["sqli"]
    assert {f.rule_id.split(".")[0] for f in result.findings} >= {"sqli"}


# ------------------------------------------------------------- failure paths


async def test_authentication_failure_fails_the_scan(tmp_path: Path) -> None:
    async def hook(request: httpx.Request) -> httpx.Response | None:
        if request.url.path == "/auth/login":
            return json_response({"error": "bad credentials"}, 401)
        return None

    api = FakeApi(hook=hook)
    engine, store = _engine(
        tmp_path,
        api,
        auth={
            "identities": {
                "default": {
                    "type": "login",
                    "login": {
                        "path": "/auth/login",
                        "body": {"username": "a", "password": "b"},
                    },
                }
            }
        },
    )
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.errors[0].startswith("authentication failed")
    assert result.failure == "auth"
    assert api.paths() == ["/auth/login"]  # nothing else was sent
    assert store.load_result(result.id).status is ScanStatus.FAILED


async def test_unreachable_target_fails(tmp_path: Path) -> None:
    async def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    spec = write_spec(tmp_path)
    config = make_config(target={"base_url": TARGET, "spec": spec})
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(down))
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "target_unreachable"
    assert "unreachable" in result.errors[0]


@pytest.mark.parametrize("graphql", [False, True])
async def test_unreachable_target_without_a_spec_is_not_a_spec_problem(
    tmp_path: Path, graphql: bool
) -> None:
    """Spec probing / introspection against a dead target: target_unreachable."""
    urls: set[str] = set()

    async def down(request: httpx.Request) -> httpx.Response:
        urls.add(str(request.url))
        raise httpx.ConnectError("connection refused", request=request)

    target: dict[str, Any] = {"base_url": TARGET}
    if graphql:
        target["graphql_endpoint"] = "/graphql"
    config = make_config(target=target)
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(down))
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "target_unreachable"
    assert "unreachable" in result.errors[0]
    # a dead target is detected at the first location: the other well-known
    # spec URLs are not probed (each would be retried) one after the other
    assert len(urls) == 1, urls


async def test_completed_scans_have_no_failure_kind(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path, FakeApi(), scan=SQLI_ONLY)
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert result.failure is None


async def test_rejected_credentials_produce_a_warning(tmp_path: Path) -> None:
    api = FakeApi(token="something-else")
    engine, _ = _engine(tmp_path, api, auth=_bearer(), scan=SQLI_ONLY)
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert any("credentials were rejected" in w for w in result.warnings)


async def test_budget_exhaustion_ends_incomplete(tmp_path: Path) -> None:
    api = FakeApi(sqli=False)
    engine, store = _engine(
        tmp_path, api, safety={"allowed_domains": ["api.test"], "max_requests": 6}
    )
    result = await engine.run()
    assert result.status is ScanStatus.INCOMPLETE
    assert any("budget" in e for e in result.errors)
    assert len(api.requests) <= 6
    assert store.load_result(result.id).status is ScanStatus.INCOMPLETE


async def test_time_limit_ends_incomplete(tmp_path: Path) -> None:
    api = FakeApi(sqli=False, delay=0.05)
    engine, _ = _engine(
        tmp_path, api, safety={"allowed_domains": ["api.test"], "max_duration": 0.3}
    )
    result = await engine.run()
    assert result.status is ScanStatus.INCOMPLETE
    assert any("time limit" in e for e in result.errors)


async def test_dry_run_sends_nothing_after_discovery(tmp_path: Path) -> None:
    api = FakeApi()
    engine, _ = _engine(
        tmp_path, api, safety={"allowed_domains": ["api.test"], "dry_run": True}
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert api.requests == []
    assert result.stats.requests_sent == 0
    assert result.stats.attack_cases > 0
    # what *would* have been sent is counted as blocked by the dry-run switch
    # (and recorded in the audit log)
    assert result.stats.requests_blocked >= result.stats.endpoints
    assert not [f for f in result.findings if f.rule_id.startswith("sqli")]


# ------------------------------------------------------------- cancellation


async def test_cancel_mid_scan_returns_a_consistent_partial_result(
    tmp_path: Path,
) -> None:
    api = FakeApi(delay=0.02)
    bus = EventBus()
    engine, store = _engine(tmp_path, api, events=bus)

    def on_event(event: ScanEvent) -> None:
        if event.type == "phase.started" and event.data["phase"] == "active":
            engine.cancel()
            engine.cancel()  # idempotent

    bus.subscribe(on_event)
    result = await asyncio.wait_for(engine.run(), timeout=30)
    assert result.status is ScanStatus.CANCELLED
    assert engine.cancel_requested
    stored = store.load_result(result.id)
    assert stored.status is ScanStatus.CANCELLED
    assert stored.finished_at is not None
    assert not (store.path(result.id) / OWNER_FILE).exists()
    events = store.load_events(result.id)
    assert events[-1].type == "scan.finished"
    assert events[-1].data["status"] == "cancelled"
    assert {c.key for c in result.coverage} == {c.key for c in stored.coverage}


async def test_cancel_while_the_run_directory_is_created_still_saves(
    tmp_path: Path,
) -> None:
    """Regression: a cancel during store.create() used to skip the final save."""
    import threading

    started = threading.Event()

    class SlowStore(RunStore):
        def create(self, *args: Any, **kwargs: Any) -> Path:
            started.set()
            time_to_finish = threading.Event()
            time_to_finish.wait(0.3)  # the worker thread keeps running after cancel
            return super().create(*args, **kwargs)

    api = FakeApi()
    store = SlowStore(tmp_path / "data")
    engine, _ = _engine(tmp_path, api, store=store)

    async def cancel_during_setup() -> None:
        await asyncio.to_thread(started.wait, 5)
        engine.cancel()

    canceller = asyncio.ensure_future(cancel_during_setup())
    result = await asyncio.wait_for(engine.run(), timeout=30)
    await canceller
    assert result.status is ScanStatus.CANCELLED
    assert api.requests == []
    stored = store.load_result(result.id)
    assert stored.status is ScanStatus.CANCELLED
    assert stored.finished_at is not None
    assert not (store.path(result.id) / OWNER_FILE).exists()


async def test_cancel_before_run_ends_immediately(tmp_path: Path) -> None:
    api = FakeApi()
    engine, _ = _engine(tmp_path, api)
    engine.cancel()
    result = await engine.run()
    assert result.status is ScanStatus.CANCELLED
    assert api.requests == []


@pytest.mark.parametrize("steps", [1, 2])
async def test_cancel_before_the_pipeline_starts_still_finalizes(
    tmp_path: Path, steps: int
) -> None:
    """Regression: cancel() between run() and the pipeline's first step.

    The pipeline task was cancelled before entering its ``try``: run() raised
    CancelledError, nothing was saved and the result stayed ``None``.
    """
    api = FakeApi()
    engine, store = _engine(tmp_path, api)
    task = asyncio.ensure_future(engine.run())
    for _ in range(steps):
        await asyncio.sleep(0)
    engine.cancel()
    result = await asyncio.wait_for(task, timeout=30)
    assert result.status is ScanStatus.CANCELLED
    assert engine.result is result
    assert api.requests == []
    stored = store.load_result(result.id)
    assert stored.status is ScanStatus.CANCELLED
    assert not (store.path(result.id) / OWNER_FILE).exists()
    events = store.load_events(result.id)
    assert events[-1].type == "scan.finished"
    assert events[-1].data["status"] == "cancelled"


async def test_cancel_from_another_thread(tmp_path: Path) -> None:
    api = FakeApi(delay=0.02)
    bus = EventBus()
    engine, _ = _engine(tmp_path, api, events=bus)

    async def canceller() -> None:
        while engine.context is None or not engine.context.cases:
            await asyncio.sleep(0.01)
        await asyncio.to_thread(engine.cancel)

    task = asyncio.ensure_future(canceller())
    result = await asyncio.wait_for(engine.run(), timeout=30)
    await task
    assert result.status is ScanStatus.CANCELLED


async def test_cancelling_the_calling_task_still_saves_the_result(
    tmp_path: Path,
) -> None:
    api = FakeApi(delay=0.05)
    engine, store = _engine(tmp_path, api)
    task = asyncio.ensure_future(engine.run())
    while not api.requests:
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert engine.result is not None
    assert engine.result.status is ScanStatus.CANCELLED
    assert store.load_result(engine.scan_id).status is ScanStatus.CANCELLED


# ------------------------------------------------------------ custom phases


class _InjectFindings:
    """A phase that reports canned findings (tests the finding pipeline)."""

    name = "inject"
    sends_requests = False

    def __init__(self, findings: list[Finding]) -> None:
        self.findings = findings

    def enabled(self, config: Any) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        for finding in self.findings:
            await ctx.add_finding(finding)


class _Sleep:
    """A phase that only waits (lets the heartbeat tick)."""

    name = "sleep"
    sends_requests = False

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds

    def enabled(self, config: Any) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        await asyncio.sleep(self.seconds)


class _Broken:
    name = "broken"

    def __init__(
        self, *, critical: bool = False, error: Exception | None = None
    ) -> None:
        self.critical = critical
        self.error = error or RuntimeError("boom")

    def enabled(self, config: Any) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        raise self.error


class _Disabled:
    name = "disabled"
    ran = False

    def enabled(self, config: Any) -> bool:
        return False

    async def run(self, ctx: EngineContext) -> None:  # pragma: no cover - never runs
        _Disabled.ran = True


def _exchange(n: int) -> Exchange:
    return Exchange(
        id=f"ex{n}",
        spec=RequestSpec(method="GET", path="/items", query=[("q", f"' payload {n}")]),
    )


def _finding(
    confidence: Confidence, severity: Severity = Severity.HIGH, n: int = 0, **kw: Any
) -> Finding:
    data: dict[str, Any] = {
        "rule_id": "test.rule",
        "title": "Test",
        "category": "test",
        "severity": severity,
        "confidence": confidence,
        "method": "GET",
        "path": "/items",
        "parameter": "q",
        "location": ParamLocation.QUERY,
        "payload": f"' payload {n}",
        "evidence": Evidence(
            summary=f"seen {n}", matched=[f"m{n}"], exchanges=[_exchange(n)]
        ),
    }
    data.update(kw)
    return Finding(**data)


async def test_duplicate_findings_are_merged_and_confidence_filtered(
    tmp_path: Path,
) -> None:
    findings = [
        _finding(Confidence.TENTATIVE, Severity.MEDIUM, 1),
        _finding(Confidence.FIRM, Severity.HIGH, 2),
        *[_finding(Confidence.TENTATIVE, Severity.LOW, n) for n in range(3, 7)],
        _finding(Confidence.TENTATIVE, rule_id="other.rule", n=9),
    ]
    bus = EventBus()
    seen: list[ScanEvent] = []
    bus.subscribe(seen.append)
    engine, store = _engine(
        tmp_path,
        FakeApi(),
        events=bus,
        phases=[DiscoveryPhase(), _InjectFindings(findings), _Disabled()],
        reporting={"min_confidence": "firm"},
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert [f.rule_id for f in result.findings] == [
        "test.rule"
    ]  # other.rule is tentative
    merged = result.findings[0]
    assert merged.confidence is Confidence.FIRM and merged.severity is Severity.HIGH
    assert len(merged.evidence.exchanges) == 3  # capped
    assert {"m1", "m2", "m3"} <= set(merged.evidence.matched)
    assert merged.poc and "curl" in merged.poc
    # only issues at >= min_confidence are announced, once each
    assert [e.data["rule_id"] for e in seen if e.type == "finding"] == ["test.rule"]
    # but the incremental log keeps everything (crash safety)
    assert {f.rule_id for f in store.load_findings(result.id)} == {
        "test.rule",
        "other.rule",
    }
    assert result.stats.findings == 1
    assert not _Disabled.ran


async def test_include_poc_false_leaves_findings_without_poc(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        phases=[DiscoveryPhase(), _InjectFindings([_finding(Confidence.FIRM)])],
        reporting={"include_poc": False},
    )
    result = await engine.run()
    assert result.findings[0].poc is None


async def test_optional_phase_failure_ends_incomplete(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        phases=[DiscoveryPhase(), BaselinePhase(), _Broken(), PlanningPhase()],
    )
    result = await engine.run()
    assert result.status is ScanStatus.INCOMPLETE
    assert any("broken phase" in e and "boom" in e for e in result.errors)
    assert engine.context is not None and engine.context.cases  # later phases still ran


async def test_critical_phase_failure_fails(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path, FakeApi(), phases=[DiscoveryPhase(), _Broken(critical=True)]
    )
    result = await engine.run()
    assert result.status is ScanStatus.FAILED
    assert result.failure == "internal"
    assert "internal error in the broken phase" in result.errors[0]


async def test_checks_that_crash_are_reported_as_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from chaos_kitten.detection import registry

    check = registry.get_active_check("sqli")

    async def explode(*args: Any, **kwargs: Any) -> list[Finding]:
        raise ValueError("kaboom")

    monkeypatch.setattr(check, "run", explode)
    engine, _ = _engine(tmp_path, FakeApi(), scan=SQLI_ONLY)
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert any("kaboom" in w for w in result.warnings)


async def test_slow_cases_time_out(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path, FakeApi(delay=0.2), scan={"profiles": ["sqli"]}, case_timeout=0.1
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert any("timed out" in w for w in result.warnings)


async def test_interceptor_can_modify_and_veto_requests(tmp_path: Path) -> None:
    async def interceptor(spec: RequestSpec) -> RequestSpec | None:
        if spec.path == "/me":
            return None  # vetoed
        return spec.model_copy(
            update={"headers": {**spec.headers, "X-Reviewed": "yes"}}
        )

    api = FakeApi()
    engine, _ = _engine(
        tmp_path,
        api,
        interceptor=interceptor,
        scan={"profiles": ["sqli"], "interactive": True},
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert "/me" not in api.paths()
    assert api.requests and all(
        r.headers.get("x-reviewed") == "yes" for r in api.requests
    )


async def test_interactive_mode_without_interceptor_warns(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path, FakeApi(), scan={"profiles": ["sqli"], "interactive": True}
    )
    result = await engine.run()
    assert any("interactive" in w for w in result.warnings)


# --------------------------------------------------------------------- LLM


class FakeAssistant:
    def __init__(self, focus: list[str]) -> None:
        self.calls_made = 0
        self.focus = focus
        self.suggested: list[str] = []
        self.triaged: list[str] = []
        self.original: dict[str, Severity] = {}

    async def focus_endpoints(self, goal: str, surface: Any) -> list[str]:
        self.calls_made += 1
        return [*self.focus, "GET /not-in-the-spec"]

    async def suggest_payloads(
        self, endpoint: Any, profile: Any, point: Any
    ) -> list[Any]:
        from chaos_kitten.models.attack import Payload

        self.calls_made += 1
        self.suggested.append(f"{endpoint.key}:{point.name}")
        return [
            Payload(value="'llm-quote"),
            Payload(value="x; rm -rf /", destructive=True),
        ]

    async def triage(self, finding: Finding) -> Finding:
        self.calls_made += 1
        self.triaged.append(finding.id)
        self.original[finding.id] = finding.severity
        return finding.model_copy(
            update={
                "severity": Severity.CRITICAL,  # must not be raised
                "confidence": Confidence.TENTATIVE,  # may be lowered
                "description": "reviewed by the assistant",
                "rule_id": "renamed",  # must be ignored
            }
        )


async def test_llm_focus_payload_augmentation_and_triage(tmp_path: Path) -> None:
    assistant = FakeAssistant(focus=["GET /items"])
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        assistant=assistant,
        scan={"profiles": ["sqli"], "goal": "find injection in search"},
        llm={"provider": "none", "max_calls": 20},
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    assert engine.context is not None
    assert engine.context.focus == ["GET /items"]
    assert engine.context.cases[0].endpoint_key == "GET /items"
    assert assistant.suggested  # injection cases were augmented
    sqli = next(f for f in result.findings if f.rule_id.startswith("sqli"))
    assert sqli.id in assistant.triaged
    assert sqli.description == "reviewed by the assistant"
    assert sqli.severity is assistant.original[sqli.id]  # never raised
    assert sqli.rule_id.startswith("sqli")
    assert sqli.confidence is Confidence.TENTATIVE
    assert assistant.calls_made <= 20


async def test_llm_budget_is_respected(tmp_path: Path) -> None:
    assistant = FakeAssistant(focus=[])
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        assistant=assistant,
        scan={"profiles": ["sqli"]},
        llm={"provider": "none", "max_calls": 2, "triage_findings": False},
    )
    await engine.run()
    assert assistant.calls_made <= 2


async def test_triage_phase_without_assistant_is_a_no_op(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        phases=[
            DiscoveryPhase(),
            _InjectFindings([_finding(Confidence.FIRM)]),
            TriagePhase(),
        ],
    )
    result = await engine.run()
    assert result.findings[0].description == ""


async def test_active_phase_alone_runs_planned_cases(tmp_path: Path) -> None:
    engine, _ = _engine(
        tmp_path,
        FakeApi(),
        phases=[DiscoveryPhase(), BaselinePhase(), PlanningPhase(), ActivePhase()],
        scan=SQLI_ONLY,
    )
    result = await engine.run()
    assert any(f.rule_id.startswith("sqli") for f in result.findings)


async def test_spec_is_unchanged_by_the_scan(tmp_path: Path) -> None:
    engine, _ = _engine(tmp_path, FakeApi(), scan=SQLI_ONLY)
    await engine.run()
    assert json.loads((tmp_path / "openapi.json").read_text()) == SPEC


def test_apply_triage_never_raises_or_renames() -> None:
    from chaos_kitten.engine.phases.triage import apply_triage

    original = _finding(Confidence.FIRM, Severity.MEDIUM, tags=["a"])
    reviewed = original.model_copy(
        update={
            "severity": Severity.CRITICAL,
            "confidence": Confidence.CERTAIN,
            "rule_id": "renamed",
            "path": "/elsewhere",
            "evidence": Evidence(summary="nothing"),
            "remediation": "patch it",
            "title": "  ",
            "tags": ["b"],
        }
    )
    merged = apply_triage(original, reviewed)
    assert merged.severity is Severity.MEDIUM
    assert merged.confidence is Confidence.FIRM
    assert (merged.rule_id, merged.path, merged.id) == (
        original.rule_id,
        original.path,
        original.id,
    )
    assert merged.evidence == original.evidence
    assert merged.title == original.title  # blank titles are ignored
    assert merged.remediation == "patch it"
    assert merged.tags == ["a", "b"]
    lowered = apply_triage(
        original,
        original.model_copy(
            update={"severity": Severity.LOW, "confidence": Confidence.TENTATIVE}
        ),
    )
    assert (lowered.severity, lowered.confidence) == (
        Severity.LOW,
        Confidence.TENTATIVE,
    )


async def test_jwt_check_sees_the_live_token_of_a_login_identity(
    tmp_path: Path,
) -> None:
    """The engine wires ``HttpExecutor.current_token`` as the credential lookup,
    so a token obtained at runtime by a ``login`` identity is tested too."""
    import base64

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps({"sub": "alice"}).encode())
    live = f"{head}.{body}.{b64(b'not-a-real-signature')}"

    def accepted(token: str) -> bool:
        if token == live:
            return True
        try:  # vulnerable: any alg=none token is accepted
            raw = token.split(".")[0]
            return bool(
                json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))[
                    "alg"
                ].lower()
                == "none"
            )
        except Exception:  # noqa: BLE001
            return False

    async def hook(request: httpx.Request) -> httpx.Response | None:
        if request.url.path == "/auth/login":
            return json_response({"access_token": live})
        if request.url.path == "/me":
            sent = request.headers.get("x-session", "")
            if sent.startswith("Token ") and accepted(sent[len("Token ") :]):
                return json_response({"id": 1, "username": "alice"})
            return json_response({"error": "unauthorized"}, 401)
        return None

    login = {
        "path": "/auth/login",
        "body": {"username": "alice"},
        "token_path": "access_token",
        "header_name": "X-Session",
        "header_prefix": "Token ",
    }
    engine, _ = _engine(
        tmp_path,
        FakeApi(hook=hook),
        auth={"identities": {"default": {"type": "login", "login": login}}},
        scan={"profiles": ["jwt"]},
    )
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED, result.errors
    rules = {(f.rule_id, f.path) for f in result.findings}
    assert ("jwt.alg_none", "/me") in rules


# -------------------------------------------------------------- heartbeat


async def test_heartbeat_runs_only_while_the_scan_runs(tmp_path: Path) -> None:
    beats: list[str] = []

    class CountingStore(RunStore):
        def heartbeat(self, scan_id: str) -> None:
            beats.append(scan_id)
            super().heartbeat(scan_id)

    store = CountingStore(tmp_path / "data")
    engine, _ = _engine(
        tmp_path, FakeApi(), store=store, phases=[DiscoveryPhase(), _Sleep(0.3)]
    )
    engine.heartbeat_interval = 0.02
    result = await asyncio.wait_for(engine.run(), timeout=30)
    assert result.status is ScanStatus.COMPLETED
    assert beats and set(beats) == {result.id}
    count = len(beats)
    await asyncio.sleep(0.1)
    assert len(beats) == count  # stopped with the scan
    assert not (store.path(result.id) / OWNER_FILE).exists()
    leftovers = [
        t
        for t in asyncio.all_tasks()
        if t is not asyncio.current_task() and "_heartbeat" in repr(t.get_coro())
    ]
    assert leftovers == []
