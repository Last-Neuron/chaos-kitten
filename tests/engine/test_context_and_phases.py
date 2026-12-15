"""EngineContext helpers and the phase registry."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.engine import phases as registry
from chaos_kitten.engine.context import PROGRESS_INTERVAL, EngineContext
from chaos_kitten.engine.events import EventBus
from chaos_kitten.engine.phases import (
    OPTIONAL_PHASES,
    Phase,
    default_phases,
    is_critical,
    load_optional_phase,
    register_phase,
    sends_requests,
    unregister_phase,
)
from chaos_kitten.engine.scanner import (
    ScanEngine,
    effective_profiles,
    load_scan_profiles,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.profiles import load_profiles
from tests.engine._support import FakeApi, factory_for, make_config, write_spec


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _ctx(clock: FakeClock | None = None, **over: Any) -> EngineContext:
    config = make_config(**over)
    bus = EventBus("scan-1")
    return EngineContext(
        config=config,
        scan_id="scan-1",
        result=ScanResult(id="scan-1", target=config.target.base_url),
        events=bus,
        clock=clock or FakeClock(),
    )


def _finding(confidence: Confidence) -> Finding:
    return Finding(
        rule_id="t.rule",
        title="t",
        category="t",
        severity=Severity.LOW,
        confidence=confidence,
        evidence=Evidence(summary="s"),
    )


# ------------------------------------------------------------------ context


def test_progress_is_throttled_but_final_events_always_pass() -> None:
    clock = FakeClock()
    ctx = _ctx(clock)
    for done in range(1, 10):  # 9 updates within one interval
        ctx.progress("active", done, 10)
    clock.now += PROGRESS_INTERVAL
    ctx.progress("active", 9, 10)
    ctx.progress("active", 10, 10)  # completion is never dropped
    events = [e for e in ctx.events.events() if e.type == "phase.progress"]
    assert [e.data["done"] for e in events] == [1, 9, 10]
    assert events[-1].data == {
        "phase": "active",
        "done": 10,
        "total": 10,
        "requests": 0,
    }


def test_progress_throttle_is_per_phase() -> None:
    ctx = _ctx()
    ctx.progress("baseline", 1, 5)
    ctx.progress("active", 1, 5)
    assert len(ctx.events.events()) == 2


async def test_findings_are_announced_once_at_min_confidence() -> None:
    ctx = _ctx(reporting={"min_confidence": "firm"})
    await ctx.add_finding(_finding(Confidence.TENTATIVE))
    assert not [e for e in ctx.events.events() if e.type == "finding"]
    stored = await ctx.add_finding(_finding(Confidence.FIRM))  # merged: now firm
    await ctx.add_finding(_finding(Confidence.CERTAIN))
    announced = [e for e in ctx.events.events() if e.type == "finding"]
    assert len(announced) == 1
    assert stored.confidence is Confidence.FIRM
    assert len(ctx.findings) == 1


def test_warnings_are_deduplicated_and_capped() -> None:
    ctx = _ctx()
    ctx.warn("same")
    ctx.warn("same")
    assert ctx.result.warnings == ["same"]
    for i in range(500):
        ctx.warn(f"w{i}")
    assert len(ctx.result.warnings) == 200


def test_mark_incomplete_is_idempotent() -> None:
    ctx = _ctx()
    ctx.mark_incomplete("budget")
    ctx.mark_incomplete("budget")
    assert ctx.incomplete_reasons == ["budget"]


def test_emitting_on_a_closed_bus_is_harmless() -> None:
    ctx = _ctx()
    ctx.events.close()
    assert ctx.emit_nowait("log", {"message": "x"}) is None
    ctx.log("info", "still fine")


def test_requirements_raise_before_setup() -> None:
    ctx = _ctx()
    with pytest.raises(RuntimeError):
        ctx.require_executor()
    with pytest.raises(RuntimeError):
        ctx.require_surface()
    with pytest.raises(RuntimeError):
        ctx.require_check_ctx()
    assert ctx.budget_stop_reason() is None
    assert ctx.should_stop() is False


async def test_run_bounded_limits_concurrency_and_stops_when_cancelled() -> None:
    ctx = _ctx(executor={"max_concurrency": 3})
    running = 0
    peak = 0
    seen: list[int] = []

    async def work(item: int) -> None:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        await asyncio.sleep(0.001)
        seen.append(item)
        running -= 1
        if item == 9:
            ctx.cancel_event.set()

    done = await ctx.run_bounded("p", list(range(50)), work)
    assert peak == 3
    assert 10 <= done < 50
    assert len(seen) == done
    assert ctx.events.events()[-1].data["done"] == done


async def test_run_bounded_with_nothing_to_do() -> None:
    ctx = _ctx()

    async def work(item: Any) -> None:  # pragma: no cover - never called
        raise AssertionError

    assert await ctx.run_bounded("p", [], work) == 0


# --------------------------------------------------------------- registry


def test_default_phases_order() -> None:
    names = [p.name for p in default_phases()]
    assert names[:4] == ["discovery", "baseline", "planning", "active"]
    assert names[-1] == "triage"
    for phase in default_phases():
        assert isinstance(phase, Phase)
    critical = {p.name for p in default_phases() if is_critical(p)}
    assert critical == {"discovery", "baseline", "planning"}
    assert not sends_requests(next(p for p in default_phases() if p.name == "triage"))


def test_optional_phases_are_loaded_lazily(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(
        OPTIONAL_PHASES, "race", ("tests.engine._optional_phase", "SamplePhase")
    )
    monkeypatch.setitem(
        OPTIONAL_PHASES, "fuzz", ("tests.engine._no_such_module", "FuzzPhase")
    )
    monkeypatch.setitem(
        OPTIONAL_PHASES, "stateful", ("tests.engine._optional_phase", "Missing")
    )
    phase = load_optional_phase("race")
    assert phase is not None and phase.name == "sample"
    assert load_optional_phase("fuzz") is None
    assert load_optional_phase("stateful") is None
    names = [p.name for p in default_phases()]
    assert names == ["discovery", "baseline", "planning", "active", "sample", "triage"]


def test_optional_phase_with_a_broken_import_is_not_hidden(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(
        OPTIONAL_PHASES, "race", ("tests.engine._broken_phase", "RacePhase")
    )
    with pytest.raises(ModuleNotFoundError):
        load_optional_phase("race")


def test_register_phase() -> None:
    class Extra:
        name = "extra"

        def enabled(self, config: Any) -> bool:
            return True

        async def run(self, ctx: EngineContext) -> None:
            return None

    register_phase("extra", Extra)
    try:
        names = [p.name for p in default_phases()]
        assert names.index("extra") == len(names) - 2  # just before triage
    finally:
        unregister_phase("extra")
    assert "extra" not in [p.name for p in default_phases()]
    for bad in ("", "active", "race"):
        with pytest.raises(ValueError):
            register_phase(bad, Extra)
    unregister_phase("never-registered")


async def test_optional_phase_runs_inside_a_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setitem(
        OPTIONAL_PHASES, "race", ("tests.engine._optional_phase", "SamplePhase")
    )
    config = make_config(
        target={"base_url": "http://api.test", "spec": write_spec(tmp_path)},
        scan={"profiles": ["sqli"], "race": True},
    )
    engine = ScanEngine(config, persist=False, executor_factory=factory_for(FakeApi()))
    result = await engine.run()
    assert result.status is ScanStatus.COMPLETED
    messages = [
        e.data.get("message") for e in engine.events.events() if e.type == "log"
    ]
    assert "sample phase ran" in messages
    assert registry.OPTIONAL_PHASES["race"][0] == "tests.engine._optional_phase"


# ---------------------------------------------------------------- profiles


def test_effective_profiles_strip_destructive_payloads() -> None:
    profiles = load_profiles()
    destructive = [p for p in profiles if any(x.destructive for x in p.payloads)]
    if not destructive:
        pytest.skip("no built-in profile has destructive payloads")
    safe = effective_profiles(profiles, make_config())
    assert not any(x.destructive for p in safe for x in p.payloads)
    allowed = effective_profiles(
        profiles,
        make_config(safety={"allowed_domains": ["api.test"], "destructive_mode": True}),
    )
    assert any(x.destructive for p in allowed for x in p.payloads)


def test_phase_profiles_are_loaded_when_their_phase_is_enabled() -> None:
    plain = {p.check for p in load_scan_profiles(make_config())}
    assert "race" not in plain and "fuzz" not in plain
    with_race = load_scan_profiles(make_config(scan={"race": True, "fuzz": True}))
    assert {"race", "fuzz"} <= {p.check for p in with_race}
    excluded = load_scan_profiles(
        make_config(scan={"race": True, "exclude_profiles": ["race"]})
    )
    assert "race" not in {p.check for p in excluded}
    ids = [p.id for p in with_race]
    assert ids == sorted(ids)
