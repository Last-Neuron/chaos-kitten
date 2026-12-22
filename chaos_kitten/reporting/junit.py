"""JUnit XML for CI test-report viewers (GitLab, Jenkins, Azure DevOps, ...).

Layout:

* one ``<testsuite>`` per finding category; each finding is a ``<testcase>``
  (``classname`` = rule id, ``name`` = endpoint + parameter). Findings at or
  above ``fail_on`` (default: low) are ``<failure>``s; less severe ones pass
  and carry their details in ``<system-out>``;
* a ``coverage`` suite with a passing test per endpoint without findings and a
  ``<skipped>`` one per endpoint that was not tested;
* a ``scan`` suite whose single test fails (incomplete) or errors
  (failed/cancelled) when the scan did not complete.

The XML is built with :mod:`xml.etree.ElementTree` (correct escaping) after
removing characters XML 1.0 cannot carry.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Sequence
from datetime import timezone
from urllib.parse import urlsplit

from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding, location_label, mcp_location
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.reporting._text import shorten, xml_safe
from chaos_kitten.reporting.summary import duration_seconds

__all__ = ["render_junit"]


def _x(text: object, limit: int | None = None) -> str:
    value = xml_safe(str(text) if text is not None else "")
    if limit is not None and len(value) > limit:
        value = value[: limit - 1] + "…"
    return value


def _finding_details(finding: Finding) -> str:
    lines = [
        f"Severity:   {finding.severity.value}",
        f"Confidence: {finding.confidence.value}",
        f"Rule:       {finding.rule_id}",
        f"Endpoint:   {finding.endpoint or '(scan-wide)'}",
    ]
    _, tool, parameter = mcp_location(finding.path, finding.parameter)
    if tool:
        lines.append(f"MCP tool:   {tool}")
    if parameter:
        loc = f"{finding.location.value}:" if finding.location else ""
        lines.append(f"Parameter:  {loc}{parameter}")
    if finding.payload:
        lines.append(f"Payload:    {shorten(finding.payload, 500)}")
    if finding.cwe or finding.owasp:
        lines.append(f"Classes:    {', '.join([*finding.cwe, *finding.owasp])}")
    lines += ["", f"Evidence: {finding.evidence.summary}"]
    if finding.evidence.matched:
        lines.append(
            "Matched: " + ", ".join(shorten(m, 120) for m in finding.evidence.matched)
        )
    if finding.description:
        lines += ["", finding.description]
    if finding.poc:
        lines += ["", "Proof of concept:", finding.poc]
    if finding.remediation:
        lines += ["", "Remediation:", finding.remediation]
    if finding.references:
        lines += ["", "References:", *finding.references]
    lines += ["", f"Finding id: {finding.id}"]
    return _x("\n".join(lines), 20_000)


def _case_name(finding: Finding) -> str:
    path, tool, parameter = mcp_location(finding.path, finding.parameter)
    method = (finding.method or "").upper()
    name = " ".join(part for part in (method, path or "") if part) or "(scan-wide)"
    if tool:
        name += f" · tool {tool}"
    if parameter:
        loc = f"{finding.location.value}:" if finding.location else ""
        name += f" [{loc}{parameter}]"
    return _x(name, 500)


def _suite(parent: ET.Element, name: str, timestamp: str, hostname: str) -> ET.Element:
    return ET.SubElement(
        parent,
        "testsuite",
        {
            "name": _x(name, 200),
            "tests": "0",
            "failures": "0",
            "errors": "0",
            "skipped": "0",
            "time": "0",
            "timestamp": timestamp,
            "hostname": hostname,
        },
    )


def _bump(suite: ET.Element, key: str) -> None:
    suite.set(key, str(int(suite.get(key, "0")) + 1))


def _finding_suites(
    root: ET.Element, findings: Sequence[Finding], fail_on: Severity, ts: str, host: str
) -> None:
    by_category: dict[str, list[Finding]] = {}
    for f in findings:
        by_category.setdefault(f.category or "uncategorized", []).append(f)
    for category in sorted(by_category):
        suite = _suite(root, category, ts, host)
        for f in by_category[category]:
            case = ET.SubElement(
                suite,
                "testcase",
                {
                    "classname": _x(f"chaos_kitten.{f.rule_id}", 300),
                    "name": _case_name(f),
                    "time": "0",
                },
            )
            _bump(suite, "tests")
            details = _finding_details(f)
            if f.accepted is not None:
                ET.SubElement(
                    case,
                    "skipped",
                    {"message": _x(f"accepted: {f.accepted.reason}", 500)},
                )
                _bump(suite, "skipped")
            elif f.severity.rank >= fail_on.rank:
                failure = ET.SubElement(
                    case,
                    "failure",
                    {
                        "message": _x(
                            f"[{f.severity.value.upper()}/{f.confidence.value}] {f.title}",
                            500,
                        ),
                        "type": f.severity.value,
                    },
                )
                failure.text = details
                _bump(suite, "failures")
            else:
                ET.SubElement(case, "system-out").text = details


def _coverage_suite(root: ET.Element, result: ScanResult, ts: str, host: str) -> None:
    if not result.coverage:
        return
    hit = {f.endpoint for f in result.findings if f.endpoint}
    suite = _suite(root, "coverage", ts, host)
    for cov in result.coverage:
        key = cov.key or f"{cov.method.upper()} {cov.path}"
        if key in hit:
            continue  # reported (and failing) in a category suite
        method, _, where = key.partition(" ")
        name = location_label(method, where) if where else key
        case = ET.SubElement(
            suite,
            "testcase",
            {"classname": "chaos_kitten.coverage", "name": _x(name, 500), "time": "0"},
        )
        _bump(suite, "tests")
        if cov.skipped_reason:
            ET.SubElement(case, "skipped", {"message": _x(cov.skipped_reason, 500)})
            _bump(suite, "skipped")
        else:
            ET.SubElement(case, "system-out").text = _x(
                f"{cov.requests} requests, {cov.attack_cases} attack cases, no findings."
            )
    for key, item in result.untested():
        case = ET.SubElement(
            suite,
            "testcase",
            {
                "classname": f"chaos_kitten.coverage.{item.check}",
                "name": _x(f"{key} ({item.check.upper()})", 500),
                "time": "0",
            },
        )
        _bump(suite, "tests")
        said = "not tested" if item.outcome == "not_tested" else "unclear"
        ET.SubElement(case, "skipped", {"message": _x(f"{said}: {item.reason}", 500)})
        _bump(suite, "skipped")
    if suite.get("tests") == "0":
        root.remove(suite)


def _scan_suite(root: ET.Element, result: ScanResult, ts: str, host: str) -> None:
    suite = _suite(root, "scan", ts, host)
    suite.set("time", f"{duration_seconds(result):.3f}")
    case = ET.SubElement(
        suite,
        "testcase",
        {
            "classname": "chaos_kitten.scan",
            "name": "scan completed",
            "time": f"{duration_seconds(result):.3f}",
        },
    )
    _bump(suite, "tests")
    text = "\n".join(
        [f"status: {result.status.value}", *result.errors, *result.warnings]
    )
    if result.status == ScanStatus.INCOMPLETE:
        ET.SubElement(
            case, "failure", {"message": "scan incomplete", "type": "incomplete"}
        ).text = _x(text, 20_000)
        _bump(suite, "failures")
    elif result.status in (ScanStatus.FAILED, ScanStatus.CANCELLED):
        ET.SubElement(
            case,
            "error",
            {"message": f"scan {result.status.value}", "type": result.status.value},
        ).text = _x(text, 20_000)
        _bump(suite, "errors")
    elif text:
        ET.SubElement(case, "system-out").text = _x(text, 20_000)


def render_junit(result: ScanResult, *, fail_on: Severity = Severity.LOW) -> str:
    """Render an already prepared ``result`` as a JUnit XML document."""
    started = result.started_at
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    timestamp = (
        started.astimezone(timezone.utc)
        .replace(tzinfo=None)
        .isoformat(timespec="seconds")
    )
    try:
        host = _x(urlsplit(result.target).hostname or "target", 200)
    except ValueError:
        host = "target"

    root = ET.Element(
        "testsuites",
        {"name": _x(f"Chaos Kitten — {result.api_title or result.target}", 300)},
    )
    _finding_suites(root, result.findings, fail_on, timestamp, host)
    _coverage_suite(root, result, timestamp, host)
    _scan_suite(root, result, timestamp, host)

    totals = dict.fromkeys(("tests", "failures", "errors", "skipped"), 0)
    for suite in root.iter("testsuite"):
        for key in totals:
            totals[key] += int(suite.get(key, "0"))
    for key, value in totals.items():
        root.set(key, str(value))
    root.set("time", f"{duration_seconds(result):.3f}")
    ET.indent(root, space="  ")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        + ET.tostring(root, encoding="unicode")
        + "\n"
    )
