"""Comparing two scans."""

from __future__ import annotations

from typing import Any

from chaos_kitten.compare import compare_scans
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Acceptance, Evidence, Finding
from chaos_kitten.models.scan import EndpointCoverage, ScanResult, ScanStatus


def finding(path: str, severity: Severity = Severity.HIGH, **more: Any) -> Finding:
    return Finding(
        rule_id="sqli.error",
        title="SQL injection",
        category="injection",
        severity=severity,
        method="GET",
        path=path,
        evidence=Evidence(summary="x"),
        **more,
    )


def scan(*findings: Finding, paths: str = "/a /b /c", **more: Any) -> ScanResult:
    fields: dict[str, Any] = {
        "id": "s",
        "status": ScanStatus.COMPLETED,
        "target": "http://localhost",
        "findings": list(findings),
        "coverage": [
            EndpointCoverage(key=f"GET {p}", method="GET", path=p)
            for p in paths.split()
        ],
    }
    return ScanResult(**{**fields, **more})


def test_new_fixed_worse_and_unchanged() -> None:
    out = compare_scans(
        scan(finding("/a"), finding("/b", Severity.LOW)),
        scan(finding("/b", Severity.HIGH), finding("/c")),
    )
    assert [f.path for f in out.new] == ["/c"]
    assert [f.path for f in out.fixed] == ["/a"]
    assert [(a.severity.value, b.severity.value) for a, b in out.worse] == [
        ("low", "high")
    ]
    same = compare_scans(scan(finding("/a")), scan(finding("/a", Severity.LOW)))
    assert (len(same.unchanged), len(same.worse)) == (1, 0)


def test_gone_is_not_fixed_when_it_was_not_tested() -> None:
    old = scan(finding("/a", profile_id="sqli"), profiles=["sqli"])
    cases = {
        "the endpoint was not in the new scan": scan(paths="/b"),
        "the new scan is incomplete": scan(status=ScanStatus.INCOMPLETE),
        "profile sqli did not run": scan(profiles=["xss"]),
        "the endpoint was skipped: excluded": scan(
            coverage=[
                EndpointCoverage(
                    key="GET /a", method="GET", path="/a", skipped_reason="excluded"
                )
            ]
        ),
    }
    for why, new in cases.items():
        out = compare_scans(old, new)
        assert out.fixed == []
        assert [reason for _, reason in out.not_tested] == [why]
    assert len(compare_scans(old, scan(profiles=["sqli"])).fixed) == 1


def test_host_wide_findings_can_be_fixed() -> None:
    wide = finding("/a").model_copy(update={"id": "w", "method": None, "path": None})
    assert compare_scans(scan(wide), scan()).fixed == [wide]


def test_the_gate_counts_new_and_worse_findings_only() -> None:
    old = scan(finding("/a"))
    assert not compare_scans(old, scan(finding("/a"))).exceeds(Severity.INFO)
    out = compare_scans(old, scan(finding("/a"), finding("/b", Severity.MEDIUM)))
    assert out.exceeds(Severity.MEDIUM)
    assert not out.exceeds(Severity.HIGH)
    assert not out.exceeds(None)
    known = finding("/b", accepted=Acceptance(reason="known"))
    assert not compare_scans(old, scan(known)).exceeds(Severity.LOW)


def test_json() -> None:
    data = compare_scans(scan(finding("/a")), scan(finding("/b"), paths="/b")).to_json()
    assert data["summary"] == {
        "new": 1,
        "worse": 0,
        "fixed": 0,
        "not_tested": 1,
        "unchanged": 0,
    }
    assert data["new"][0]["endpoint"] == "GET /b"
    assert data["not_tested"][0]["why"] == "the endpoint was not in the new scan"
