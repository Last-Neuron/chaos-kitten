"""End to end: scan the Vulnerable Kitten Lab with the real engine and score it.

The lab runs in-process on an ephemeral 127.0.0.1 port (werkzeug in a
background thread); the scan is fully offline (``llm.provider = none``) and
uses the bundled demo configuration (:func:`chaos_kitten.demo.demo_config`).
The result is scored against ``examples/demo_api/expected_findings.yaml``:

* every expected finding is reported (rule, endpoint, parameter, location,
  severity and confidence as documented at the top of that file);
* no finding is attached to a safe control endpoint except the host-wide
  issues listed in ``safe_endpoint_policy.allowed_rule_patterns``.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterator
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import pytest
import yaml

from chaos_kitten.demo import demo_config
from chaos_kitten.engine import EventBus, RunStore, ScanEngine
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStatus

pytest.importorskip("flask")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_FILE = REPO_ROOT / "examples" / "demo_api" / "expected_findings.yaml"
TIME_BUDGET_S = 60.0

pytestmark = pytest.mark.e2e


# ---------------------------------------------------------------------- scoring


def _normalise_parameter(value: str | None) -> str | None:
    """``"/username"`` → ``"username"``, ``"/a/b"`` → ``"a.b"`` (expected_findings.yaml)."""
    if value is None:
        return None
    text = str(value)
    if text.startswith("/"):
        text = ".".join(part for part in text[1:].split("/") if part)
    return text


def rule_matches(finding: Finding, expectation: dict[str, Any]) -> bool:
    rule = finding.rule_id.lower()
    category = str(expectation.get("rule_category") or "").lower()
    if category and (rule == category or rule.startswith(category + ".")):
        return True
    return any(
        fnmatchcase(rule, str(pattern).lower())
        for pattern in expectation.get("rule_patterns") or ()
    )


def satisfies(finding: Finding, expectation: dict[str, Any]) -> bool:
    """Whether ``finding`` satisfies ``expectation`` (rules from the YAML header)."""
    if not rule_matches(finding, expectation):
        return False
    method, path = expectation.get("method"), expectation.get("path")
    if method is not None or path is not None:
        if (finding.method or "").upper() != str(
            method
        ).upper() or finding.path != path:
            return False
    parameter = expectation.get("parameter")
    if parameter is not None and _normalise_parameter(finding.parameter) != parameter:
        return False
    location = expectation.get("location")
    if location is not None and (
        finding.location is None or finding.location.value != location
    ):
        return False
    min_severity = expectation.get("min_severity")
    if min_severity is not None and finding.severity.rank < Severity(min_severity).rank:
        return False
    min_confidence = expectation.get("min_confidence")
    if (
        min_confidence is not None
        and finding.confidence.rank < Confidence(min_confidence).rank
    ):
        return False
    return True


def describe(finding: Finding) -> str:
    return (
        f"{finding.rule_id} {finding.method} {finding.path} "
        f"param={finding.parameter!r} loc={finding.location} "
        f"{finding.severity.value}/{finding.confidence.value}"
    )


# --------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    doc = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


@pytest.fixture(scope="module")
def lab_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    from chaos_kitten.demo.lab import start_lab_server

    with start_lab_server(data_dir=tmp_path_factory.mktemp("lab")) as server:
        yield server.url


@pytest.fixture(scope="module")
def scan(lab_url: str, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Run one full scan of the lab (shared by the assertions below)."""
    store = RunStore(tmp_path_factory.mktemp("data"))
    bus = EventBus()
    events: list[ScanEvent] = []
    bus.subscribe(events.append)
    config = demo_config(lab_url)  # exactly what `chaos-kitten scan --demo` uses
    engine = ScanEngine(config, store=store, events=bus)
    started = time.monotonic()
    result = asyncio.run(engine.run())
    elapsed = time.monotonic() - started
    return {"result": result, "events": events, "store": store, "elapsed": elapsed}


# ----------------------------------------------------------------------- tests


def test_scan_completes_offline_within_budget(scan: dict[str, Any]) -> None:
    result: ScanResult = scan["result"]
    assert result.status is ScanStatus.COMPLETED, (result.status, result.errors)
    assert scan["elapsed"] < TIME_BUDGET_S, f"scan took {scan['elapsed']:.1f}s"
    assert result.stats.endpoints >= 14
    assert result.stats.attack_cases > 0
    assert result.stats.requests_sent > 0
    assert result.api_title
    assert not result.errors


def test_every_expected_finding_is_reported(
    scan: dict[str, Any], expected: dict[str, Any]
) -> None:
    result: ScanResult = scan["result"]
    missing = [
        exp["id"]
        for exp in expected["expected_findings"]
        if not any(satisfies(f, exp) for f in result.findings)
    ]
    assert not missing, "missing expected findings: {}\nreported:\n  {}".format(
        missing, "\n  ".join(describe(f) for f in result.findings)
    )


def test_safe_endpoints_have_no_false_positives(
    scan: dict[str, Any], expected: dict[str, Any]
) -> None:
    result: ScanResult = scan["result"]
    allowed = [
        str(p).lower()
        for p in expected["safe_endpoint_policy"]["allowed_rule_patterns"]
    ]
    safe = {(e["method"], e["path"]) for e in expected["safe_endpoints"]}
    false_positives = [
        describe(f)
        for f in result.findings
        if ((f.method or "").upper(), f.path) in safe
        and not any(fnmatchcase(f.rule_id.lower(), pattern) for pattern in allowed)
    ]
    assert not false_positives, false_positives


def test_findings_carry_evidence_and_reproducible_pocs(scan: dict[str, Any]) -> None:
    result: ScanResult = scan["result"]
    ids = [f.id for f in result.findings]
    assert len(ids) == len(set(ids)), "findings are de-duplicated by id"
    for finding in result.findings:
        assert finding.evidence.summary
        assert len(finding.evidence.exchanges) <= 3
        if finding.evidence.exchanges:
            assert finding.poc and finding.poc.startswith("curl ")
            assert "alice-token" not in finding.poc and "bob-token" not in finding.poc


def test_events_and_store_are_consistent(scan: dict[str, Any]) -> None:
    result: ScanResult = scan["result"]
    events: list[ScanEvent] = scan["events"]
    store: RunStore = scan["store"]
    assert [e.seq for e in events] == list(range(1, len(events) + 1))
    assert events[0].type == "scan.started" and events[-1].type == "scan.finished"
    assert events[-1].data["status"] == "completed"
    phases = [e.data["phase"] for e in events if e.type == "phase.finished"]
    assert phases[:4] == ["discovery", "baseline", "planning", "active"]
    announced = {e.data["id"] for e in events if e.type == "finding"}
    assert {f.id for f in result.findings} <= announced

    stored = store.load_result(result.id)
    assert stored.status is ScanStatus.COMPLETED
    assert {f.id for f in stored.findings} == {f.id for f in result.findings}
    assert [s.id for s in store.list_scans()] == [result.id]
    assert len(store.load_events(result.id)) == len(events)
    config_text = store.config_path(result.id).read_text(encoding="utf-8")
    assert "alice-token" not in config_text and "bob-token" not in config_text
    audit_lines = store.audit_path(result.id).read_text(encoding="utf-8").splitlines()
    assert len(audit_lines) >= result.stats.requests_sent // 2
    assert "alice-token" not in "\n".join(audit_lines)
    assert json.loads(audit_lines[0])  # valid JSON lines
