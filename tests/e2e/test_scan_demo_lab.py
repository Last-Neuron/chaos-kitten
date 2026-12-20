"""End to end: scan the Vulnerable Kitten Lab with the real engine and score it.

The lab runs in-process on an ephemeral 127.0.0.1 port (werkzeug in a
background thread); the scan is fully offline (``llm.provider = none``) and
uses the bundled demo configuration (:func:`chaos_kitten.demo.demo_config`).
The result is scored against ``examples/demo_api/expected_findings.yaml``:

* every expected finding is reported (rule, endpoint, MCP tool, parameter,
  location, severity and confidence as documented at the top of that file);
  expectations with ``requires`` are demanded only from runs with those
  settings enabled;
* no finding is attached to a safe control endpoint (or safe MCP tool) except
  the host-wide issues listed in ``safe_endpoint_policy.allowed_rule_patterns``;
* a non-destructive scan never calls the lab's destructive MCP tool
  (``purge_notes``), checked through the lab-only ``GET /__lab/mcp-calls``.

Two scans run, each against a fresh lab: the default demo configuration
(exactly ``chaos-kitten scan --demo``) and an *advanced* run with the fuzz,
stateful and race phases and destructive mode, which must find the
mode-dependent expectations (VULN-22, VULN-23) and stay inside the scope.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import urllib.request
from collections.abc import Iterator, Mapping
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
import yaml

from chaos_kitten.demo import demo_config
from chaos_kitten.engine import EventBus, RunStore, ScanEngine
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import Exchange, JsonBody
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStatus

pytest.importorskip("flask")

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_FILE = REPO_ROOT / "examples" / "demo_api" / "expected_findings.yaml"
TIME_BUDGET_S = 60.0
#: Settings of the advanced run (see `requires` in expected_findings.yaml).
ADVANCED_OVERRIDES: dict[str, Any] = {
    "scan": {"fuzz": True, "stateful": True, "race": True},
    "safety": {"destructive_mode": True},
    "executor": {"rate_limit": 400, "burst": 50},
}
RUNS = ("default", "advanced")
_TOOL_SUFFIX = re.compile(r"#tool\.([A-Za-z0-9_.\-]{1,128})$")

pytestmark = pytest.mark.e2e


# ---------------------------------------------------------------------- scoring


def _normalise_parameter(value: str | None) -> str | None:
    """``"/username"`` → ``"username"``, ``"/a/b"`` → ``"a.b"`` (expected_findings.yaml).

    MCP tool arguments live in the JSON-RPC envelope:
    ``"/params/arguments/order_id"`` and ``"params.arguments.order_id"`` → ``"order_id"``.
    """
    if value is None:
        return None
    text = str(value)
    if text.startswith("/"):
        text = ".".join(part for part in text[1:].split("/") if part)
    for prefix in ("params.arguments.", "arguments."):
        if text.startswith(prefix):
            return text[len(prefix) :]
    return text


def run_settings(config: Any) -> set[str]:
    """The `requires` vocabulary of expected_findings.yaml enabled in ``config``."""
    enabled = {
        phase for phase in ("fuzz", "stateful", "race") if getattr(config.scan, phase)
    }
    if config.safety.destructive_mode:
        enabled.add("destructive_mode")
    return enabled


def demanded(entry: Mapping[str, Any], settings: set[str]) -> bool:
    return set(entry.get("requires") or ()) <= settings


def _called_tool(exchange: Exchange | None) -> str | None:
    """The MCP tool an evidence request was about (its endpoint tag or tools/call body)."""
    if exchange is None:
        return None
    found = _TOOL_SUFFIX.search(exchange.spec.tags.get("endpoint", ""))
    if found:
        return found.group(1)
    body = exchange.spec.body
    if isinstance(body, JsonBody) and isinstance(body.value, dict):
        params = body.value.get("params")
        if body.value.get("method") == "tools/call" and isinstance(params, dict):
            name = params.get("name")
            return name if isinstance(name, str) else None
    return None


def finding_tool(finding: Finding, tools: Mapping[str, set[str]]) -> str | None:
    """The MCP tool ``finding`` is about (see `mcp_tool` in expected_findings.yaml).

    ``tools`` maps each lab MCP endpoint path to its tool names.
    """
    found = _TOOL_SUFFIX.search(finding.path or "")
    if found:
        return found.group(1)
    evidence = finding.evidence
    called = {
        name
        for name in (_called_tool(e) for e in [*evidence.exchanges, evidence.baseline])
        if name
    }
    if len(called) == 1:
        return called.pop()
    names = tools.get(_mcp_path(finding.path), set())
    if finding.parameter in names:  # tool-level findings name the tool
        return finding.parameter
    text = "\n".join([finding.title, evidence.summary, *evidence.matched])
    mentioned = {
        name
        for name in names
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text)
    }
    return mentioned.pop() if len(mentioned) == 1 else None


def _mcp_path(path: str | None) -> str:
    return (path or "").split("#", 1)[0]


def rule_matches(finding: Finding, expectation: dict[str, Any]) -> bool:
    rule = finding.rule_id.lower()
    category = str(expectation.get("rule_category") or "").lower()
    if category and (rule == category or rule.startswith(category + ".")):
        return True
    return any(
        fnmatchcase(rule, str(pattern).lower())
        for pattern in expectation.get("rule_patterns") or ()
    )


def satisfies(
    finding: Finding,
    expectation: dict[str, Any],
    tools: Mapping[str, set[str]] | None = None,
) -> bool:
    """Whether ``finding`` satisfies ``expectation`` (rules from the YAML header)."""
    if not rule_matches(finding, expectation):
        return False
    method, path = expectation.get("method"), expectation.get("path")
    if method is not None or path is not None:
        if (finding.method or "").upper() != str(method).upper() or _mcp_path(
            finding.path
        ) != path:
            return False
    tool = expectation.get("mcp_tool")
    if tool is not None and finding_tool(finding, tools or {}) != tool:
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


def describe(finding: Finding, tools: Mapping[str, set[str]] | None = None) -> str:
    tool = finding_tool(finding, tools or {}) if tools else None
    return (
        f"{finding.rule_id} {finding.method} {finding.path}"
        f"{f' tool={tool}' if tool else ''} "
        f"param={finding.parameter!r} loc={finding.location} "
        f"{finding.severity.value}/{finding.confidence.value}"
    )


def is_false_positive(
    finding: Finding, expected: Mapping[str, Any], tools: Mapping[str, set[str]]
) -> bool:
    """A finding on a safe endpoint or safe MCP tool outside the host-wide policy."""
    allowed = [
        str(p).lower()
        for p in expected["safe_endpoint_policy"]["allowed_rule_patterns"]
    ]
    if any(fnmatchcase(finding.rule_id.lower(), pattern) for pattern in allowed):
        return False
    method, path = (finding.method or "").upper(), _mcp_path(finding.path)
    if (method, path) in {(e["method"], e["path"]) for e in expected["safe_endpoints"]}:
        return True
    safe_tools = {
        (t["endpoint"], t["tool"]) for t in expected.get("safe_mcp_tools") or ()
    }
    return method == "POST" and (path, finding_tool(finding, tools)) in safe_tools


# --------------------------------------------------------------------- fixtures


@pytest.fixture(scope="module")
def expected() -> dict[str, Any]:
    doc = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    return doc


@pytest.fixture(scope="module")
def mcp_tools() -> dict[str, set[str]]:
    """Tool names of the lab's MCP endpoints (for attributing MCP findings)."""
    from chaos_kitten.demo.mcp_lab import MCP_ENDPOINTS

    return {
        path: {t.name for t in server.tools} for path, server in MCP_ENDPOINTS.items()
    }


def _lab_calls(lab_url: str) -> dict[str, Any]:
    """The lab-only MCP call log (``GET /__lab/mcp-calls``; loopback only)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{lab_url}/__lab/mcp-calls", timeout=10) as response:
        data: dict[str, Any] = json.loads(response.read().decode("utf-8"))
    return data


def _run_scan(
    tmp_path_factory: pytest.TempPathFactory, name: str, overrides: dict[str, Any]
) -> Iterator[dict[str, Any]]:
    """Scan a fresh lab instance; the lab stays up for the module's assertions."""
    from chaos_kitten.demo.lab import start_lab_server

    with start_lab_server(data_dir=tmp_path_factory.mktemp(f"lab-{name}")) as server:
        store = RunStore(tmp_path_factory.mktemp(f"data-{name}"))
        bus = EventBus()
        events: list[ScanEvent] = []
        bus.subscribe(events.append)
        config = demo_config(server.url, **overrides)
        engine = ScanEngine(config, store=store, events=bus)
        started = time.monotonic()
        result = asyncio.run(engine.run())
        elapsed = time.monotonic() - started
        yield {
            "name": name,
            "result": result,
            "events": events,
            "store": store,
            "elapsed": elapsed,
            "config": config,
            "settings": run_settings(config),
            "lab_url": server.url,
            "lab_calls": _lab_calls(server.url),
        }


@pytest.fixture(scope="module")
def scan(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    """The default demo scan (exactly what `chaos-kitten scan --demo` uses)."""
    yield from _run_scan(tmp_path_factory, "default", {})


@pytest.fixture(scope="module")
def advanced_scan(tmp_path_factory: pytest.TempPathFactory) -> Iterator[dict[str, Any]]:
    """Fuzz, stateful and race phases in destructive mode, against a fresh lab."""
    yield from _run_scan(tmp_path_factory, "advanced", ADVANCED_OVERRIDES)


@pytest.fixture(params=RUNS)
def run(request: pytest.FixtureRequest) -> dict[str, Any]:
    fixture = "scan" if request.param == "default" else "advanced_scan"
    data: dict[str, Any] = request.getfixturevalue(fixture)
    return data


# ----------------------------------------------------------------------- tests


def test_scan_completes_offline_within_budget(run: dict[str, Any]) -> None:
    result: ScanResult = run["result"]
    assert result.status is ScanStatus.COMPLETED, (result.status, result.errors)
    assert run["elapsed"] < TIME_BUDGET_S, f"scan took {run['elapsed']:.1f}s"
    assert result.stats.endpoints >= 14
    assert result.stats.attack_cases > 0
    assert result.stats.requests_sent > 0
    assert result.api_title
    assert not result.errors


def test_run_settings(scan: dict[str, Any], advanced_scan: dict[str, Any]) -> None:
    assert scan["settings"] == set()
    assert advanced_scan["settings"] == {"fuzz", "stateful", "race", "destructive_mode"}
    for data in (scan, advanced_scan):
        assert data["config"].target.mcp_endpoints == ["/mcp", "/mcp-secure"]


def test_every_expected_finding_is_reported(
    run: dict[str, Any], expected: dict[str, Any], mcp_tools: dict[str, set[str]]
) -> None:
    result: ScanResult = run["result"]
    missing = [
        exp["id"]
        for exp in expected["expected_findings"]
        if demanded(exp, run["settings"])
        and not any(satisfies(f, exp, mcp_tools) for f in result.findings)
    ]
    assert not missing, "{} run: missing expected findings: {}\nreported:\n  {}".format(
        run["name"],
        missing,
        "\n  ".join(describe(f, mcp_tools) for f in result.findings),
    )


def test_mode_dependent_expectations_are_gated(expected: dict[str, Any]) -> None:
    every = {"fuzz", "stateful", "race", "destructive_mode"}
    gated = {e["id"] for e in expected["expected_findings"] if not demanded(e, set())}
    assert gated == {"bola-notes-read", "bola-notes-write", "race-coupon-redeem"}
    assert all(demanded(e, every) for e in expected["expected_findings"])
    race = next(
        e for e in expected["expected_findings"] if e["id"] == "race-coupon-redeem"
    )
    assert not demanded(race, {"race"}) and not demanded(race, {"destructive_mode"})


def test_safe_endpoints_have_no_false_positives(
    run: dict[str, Any], expected: dict[str, Any], mcp_tools: dict[str, set[str]]
) -> None:
    result: ScanResult = run["result"]
    false_positives = [
        describe(f, mcp_tools)
        for f in result.findings
        if is_false_positive(f, expected, mcp_tools)
    ]
    assert not false_positives, (run["name"], false_positives)


def test_safe_mode_never_calls_the_destructive_mcp_tool(scan: dict[str, Any]) -> None:
    calls = scan["lab_calls"]
    assert calls["purge_notes_called"] is False, calls
    assert calls["team_notes_left"] == 3, calls


def test_advanced_run_stays_in_scope(advanced_scan: dict[str, Any]) -> None:
    # purge_notes may be called in destructive mode, but nothing outside the lab.
    result: ScanResult = advanced_scan["result"]
    store: RunStore = advanced_scan["store"]
    lab = urlsplit(advanced_scan["lab_url"])
    lines = store.audit_path(result.id).read_text(encoding="utf-8").splitlines()
    assert lines
    for line in lines:
        url = urlsplit(json.loads(line)["url"])
        assert (url.scheme, url.hostname, url.port) == (
            lab.scheme,
            lab.hostname,
            lab.port,
        ), line
    assert "/__lab/" not in "\n".join(lines)  # the test hook is never scanned


def test_matcher_attributes_mcp_findings(mcp_tools: dict[str, set[str]]) -> None:
    from chaos_kitten.models.common import ParamLocation
    from chaos_kitten.models.finding import Evidence
    from chaos_kitten.models.http import RequestSpec

    def finding(**kw: Any) -> Finding:
        base: dict[str, Any] = {
            "rule_id": "sqli.error",
            "title": "SQL injection",
            "category": "injection",
            "severity": Severity.HIGH,
            "confidence": Confidence.FIRM,
            "method": "POST",
            "path": "/mcp",
            "parameter": "/params/arguments/order_id",
            "location": ParamLocation.BODY,
            "evidence": Evidence(summary="database error"),
        }
        base.update(kw)
        return Finding(**base)

    def exchange(**spec: Any) -> Exchange:
        return Exchange(spec=RequestSpec(method="POST", path="/mcp", **spec))

    exp = {
        "rule_category": "sqli",
        "rule_patterns": [],
        "method": "POST",
        "path": "/mcp",
        "mcp_tool": "lookup_order",
        "location": "body",
        "parameter": "order_id",
        "min_severity": "high",
        "min_confidence": "firm",
    }
    tagged = exchange(tags={"endpoint": "POST /mcp#tool.lookup_order"})
    called = exchange(
        body=JsonBody(
            value={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "lookup_order", "arguments": {}}}
        )
    )  # fmt: skip
    for evidence in (
        Evidence(summary="x", exchanges=[tagged]),
        Evidence(summary="x", exchanges=[called]),
        Evidence(summary="lookup_order leaks a database error"),
    ):
        assert satisfies(finding(evidence=evidence), exp, mcp_tools)
    assert satisfies(finding(path="/mcp#tool.lookup_order"), exp, mcp_tools)
    tool_level = {**exp, "parameter": None, "location": None}
    assert satisfies(finding(parameter="lookup_order"), tool_level, mcp_tools)
    assert satisfies(finding(parameter="params.arguments.order_id", evidence=Evidence(
        summary="x", exchanges=[tagged])), exp, mcp_tools)  # fmt: skip
    # wrong or ambiguous tools do not match
    other = exchange(tags={"endpoint": "POST /mcp#tool.read_file"})
    assert not satisfies(
        finding(evidence=Evidence(summary="x", exchanges=[other])), exp, mcp_tools
    )
    assert not satisfies(
        finding(evidence=Evidence(summary="lookup_order or read_file")), exp, mcp_tools
    )
    assert not satisfies(finding(evidence=Evidence(summary="x")), exp, mcp_tools)
    assert not satisfies(finding(path="/mcp-secure", evidence=Evidence(
        summary="x", exchanges=[tagged])), exp, mcp_tools)  # fmt: skip
    # safe-tool policy: get_weather on /mcp is safe, /mcp itself is not
    expected = yaml.safe_load(EXPECTED_FILE.read_text(encoding="utf-8"))
    weather = exchange(tags={"endpoint": "POST /mcp#tool.get_weather"})
    assert is_false_positive(
        finding(evidence=Evidence(summary="x", exchanges=[weather])),
        expected,
        mcp_tools,
    )
    assert not is_false_positive(
        finding(evidence=Evidence(summary="x", exchanges=[tagged])), expected, mcp_tools
    )
    assert is_false_positive(finding(path="/mcp-secure"), expected, mcp_tools)
    assert not is_false_positive(
        finding(rule_id="headers.missing", path="/mcp-secure"), expected, mcp_tools
    )


def test_findings_carry_evidence_and_reproducible_pocs(run: dict[str, Any]) -> None:
    result: ScanResult = run["result"]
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
