"""End to end: the optional fuzz / stateful / race phases on the lab add no noise.

A *fresh* lab instance (in-process, ephemeral 127.0.0.1 port) is scanned with
the bundled demo configuration plus ``scan.fuzz``, ``scan.stateful`` and
``scan.race`` enabled and ``safety.destructive_mode`` on — the most aggressive
configuration a user can choose. The result is scored with the official
benchmark scorer (``scripts/check_benchmark.py``):

* every expected vulnerability is still reported;
* no finding lands on a safe control endpoint (beyond the host-wide issues the
  expectations file allows);
* the scan completes, offline, within the time budget, and the advanced
  phases actually ran.

The rate limit is raised for speed only; every other setting is the demo's.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import time
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

from chaos_kitten.demo import demo_config
from chaos_kitten.engine import EventBus, RunStore, ScanEngine
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStatus

pytest.importorskip("flask")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_FILE = REPO_ROOT / "examples" / "demo_api" / "expected_findings.yaml"
SCORER_FILE = REPO_ROOT / "scripts" / "check_benchmark.py"
TIME_BUDGET_S = 60.0
ADVANCED_PHASES = ("fuzz", "stateful", "race")

pytestmark = [pytest.mark.e2e, pytest.mark.slow]


def _scorer() -> ModuleType:
    """``scripts/check_benchmark.py`` (a standalone script, not a package module)."""
    name = "_chaos_kitten_check_benchmark"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, SCORER_FILE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up by name
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def advanced_scan(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    from chaos_kitten.demo.lab import start_lab_server

    events: list[ScanEvent] = []
    bus = EventBus()
    bus.subscribe(events.append)
    with start_lab_server(data_dir=tmp_path_factory.mktemp("lab-adv")) as server:
        config = demo_config(
            server.url,
            scan={"fuzz": True, "stateful": True, "race": True},
            safety={"destructive_mode": True},
            executor={"rate_limit": 400, "burst": 50},
        )
        engine = ScanEngine(
            config, store=RunStore(tmp_path_factory.mktemp("data-adv")), events=bus
        )
        started = time.monotonic()
        result = asyncio.run(engine.run())
        elapsed = time.monotonic() - started
    return {"result": result, "events": events, "elapsed": elapsed}


def test_advanced_phases_run_and_the_scan_completes(
    advanced_scan: dict[str, Any],
) -> None:
    result: ScanResult = advanced_scan["result"]
    assert result.status is ScanStatus.COMPLETED, (result.status, result.errors)
    assert not result.errors
    assert advanced_scan["elapsed"] < TIME_BUDGET_S
    finished = [
        e.data["phase"]
        for e in advanced_scan["events"]
        if e.type == "phase.finished" and "error" not in e.data
    ]
    assert set(ADVANCED_PHASES) <= set(finished), finished


def test_advanced_phases_keep_the_benchmark_green_with_zero_false_positives(
    advanced_scan: dict[str, Any],
) -> None:
    scorer = _scorer()
    expected = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    result: ScanResult = advanced_scan["result"]
    # Every mode-dependent expectation (`requires`) is demanded from this run.
    bench = scorer.evaluate(
        result.model_dump(mode="json"), expected, settings=scorer.RUN_SETTINGS
    )
    table = scorer.render_markdown(bench)
    assert not any(r.skipped for r in bench.expectations), table
    assert not bench.false_positives, table
    assert not bench.missing, table
    assert bench.passed, table


def test_fuzz_findings_are_evidence_backed(advanced_scan: dict[str, Any]) -> None:
    """Fuzz findings say what was sent and carry the failing exchange."""
    result: ScanResult = advanced_scan["result"]
    for finding in result.findings:
        if not finding.rule_id.startswith("fuzz."):
            continue
        assert finding.evidence.exchanges, finding.rule_id
        response = finding.evidence.exchanges[0].response
        assert response is not None and response.status >= 500
        assert finding.parameter and finding.evidence.summary
