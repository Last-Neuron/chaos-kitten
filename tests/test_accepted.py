"""The accepted-findings file and what it changes."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from chaos_kitten.accepted import (
    AcceptedFinding,
    add_accepted,
    apply_accepted,
    load_accepted,
)
from chaos_kitten.exceptions import ConfigError
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.reporting import render

DAY = date(2027, 1, 15)


def finding(path: str = "/a", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id="sqli.error",
        title="SQL injection",
        category="injection",
        severity=severity,
        method="GET",
        path=path,
        evidence=Evidence(summary="x"),
    )


def scan(*findings: Finding) -> ScanResult:
    return ScanResult(
        id="s1",
        status=ScanStatus.COMPLETED,
        target="http://localhost",
        findings=list(findings),
    )


def entry(f: Finding, **more: object) -> AcceptedFinding:
    return AcceptedFinding.model_validate(
        {"id": f.id, "severity": f.severity, "reason": "behind the VPN", **more}
    )


# ------------------------------------------------------------------- the file


def test_write_and_read(tmp_path: Path) -> None:
    file = tmp_path / "sec" / "accepted.yaml"
    entries = [
        entry(finding("/a"), rule="sqli.error", where="GET /a · tool x"),
        entry(finding("/b"), reason="line one\nline two: # not a comment", until=DAY),
    ]
    add_accepted(file, entries)
    assert load_accepted(file) == entries
    assert "until: 2027-01-15" in file.read_text("utf-8")
    assert [p.name for p in file.parent.iterdir()] == ["accepted.yaml"]


def test_adding_keeps_comments_and_order(tmp_path: Path) -> None:
    file = tmp_path / "a.yaml"
    file.write_text(
        "version: 1\naccepted:\n# agreed with the team\n"
        f"- id: {finding('/a').id}\n  reason: known  # ticket 7\n"
    )
    add_accepted(file, [entry(finding("/b"))])
    text = file.read_text("utf-8")
    assert "# agreed with the team" in text
    assert "# ticket 7" in text
    assert [e.reason for e in load_accepted(file)] == ["known", "behind the VPN"]


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\naccepted: []\n",
        "version: 1\n",
        "{version: 1, accepted: [{id: a, reason: b}]}\n",
        "version: 1\naccepted:\n    - {id: a, reason: b}\n",
    ],
)
def test_adding_works_with_any_yaml_style(tmp_path: Path, text: str) -> None:
    file = tmp_path / "a.yaml"
    file.write_text(text)
    before = load_accepted(file)
    add_accepted(file, [entry(finding("/b"))])
    assert load_accepted(file) == [*before, entry(finding("/b"))]


def test_accepting_again_replaces_the_entry(tmp_path: Path) -> None:
    file = tmp_path / "a.yaml"
    add_accepted(file, [entry(finding("/a")), entry(finding("/b"))])
    add_accepted(file, [entry(finding("/a"), reason="new reason")])
    assert [e.reason for e in load_accepted(file)] == ["new reason", "behind the VPN"]


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        ("accepted: []", "version"),
        ("version: 2", "version"),
        ("- a", "not a list of accepted findings"),
        ("", "not a list of accepted findings"),
        ("version: 1\naccepted: [{id: a}]", "reason"),
        ("version: 1\naccepted: [{id: a, reason: ''}]", "reason"),
        ("version: 1\naccepted: [{id: a, reason: b, ends: 1}]", "ends"),
        ("version: 1\naccepted: [{id: a, reason: b}, {id: a, reason: c}]", "twice"),
        ("version: 1\naccepted: [", "not valid YAML (line 2)"),
        ("version: 1\naccepted: !!python/object:os.system {}", "not valid YAML"),
        ("version: 1\naccepted: [{id: a, reason: b, until: 2027-13-99}]", ""),
    ],
)
def test_a_broken_file_is_an_error(tmp_path: Path, text: str, problem: str) -> None:
    file = tmp_path / "a.yaml"
    file.write_text(text)
    with pytest.raises(ConfigError) as error:
        load_accepted(file)
    assert problem in str(error.value)


def test_a_missing_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no file with accepted findings"):
        load_accepted(tmp_path / "a.yaml")


# ------------------------------------------------------------------- applying


def test_an_accepted_finding_does_not_count() -> None:
    result = scan(finding("/a"), finding("/b", Severity.LOW))
    assert result.exceeds(Severity.HIGH)
    report = apply_accepted(result, [entry(finding("/a"))], on=DAY)
    assert not result.exceeds(Severity.HIGH)
    assert result.exceeds(Severity.LOW)
    assert (len(report.accepted), result.accepted_count()) == (1, 1)
    assert result.warnings == []


def test_it_counts_again_after_its_last_day() -> None:
    entries = [entry(finding("/a"), until=DAY)]
    result = scan(finding("/a"))
    apply_accepted(result, entries, on=DAY)
    assert not result.exceeds(Severity.HIGH)
    report = apply_accepted(result, entries, on=date(2027, 1, 16))
    assert result.exceeds(Severity.HIGH)
    assert len(report.expired) == 1
    assert "it was accepted until 2027-01-15" in result.warnings[0]


def test_it_counts_again_when_it_gets_worse() -> None:
    result = scan(finding("/a", Severity.CRITICAL))
    report = apply_accepted(result, [entry(finding("/a", Severity.LOW))], on=DAY)
    assert result.exceeds(Severity.HIGH)
    assert len(report.worse) == 1
    assert "critical now and was accepted as low" in result.warnings[0]
    milder = scan(finding("/a", Severity.INFO))
    apply_accepted(milder, [entry(finding("/a", Severity.LOW))], on=DAY)
    assert milder.accepted_count() == 1


def test_entries_without_a_finding_are_listed() -> None:
    report = apply_accepted(scan(), [entry(finding("/a"))], on=DAY)
    assert [e.id for e in report.unused] == [finding("/a").id]


# -------------------------------------------------------------------- reports


def test_reports_show_accepted_findings_without_failing() -> None:
    result = scan(finding("/a"), finding("/b", Severity.LOW))
    apply_accepted(result, [entry(finding("/a"), until=DAY)], on=DAY)
    junit = str(render(result, "junit"))
    assert '<skipped message="accepted: behind the VPN"' in junit
    assert junit.count("<failure") == 1
    markdown = str(render(result, "markdown"))
    assert "**Accepted until 2027-01-15:** behind the VPN" in markdown
    assert markdown.index("GET /b") < markdown.index("GET /a")
    assert "behind the VPN (until 2027-01-15)" in str(render(result, "html"))
    results = json.loads(str(render(result, "sarif")))["runs"][0]["results"]
    assert [r.get("suppressions") for r in results] == [
        None,
        [
            {
                "kind": "external",
                "status": "accepted",
                "justification": "behind the VPN",
            }
        ],
    ]
    stored = ScanResult.model_validate_json(str(render(result, "json")))
    assert stored.accepted_count() == 1
