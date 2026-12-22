"""Markdown (GitHub) and JUnit XML renderers."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from chaos_kitten.models import (
    Confidence,
    Evidence,
    Finding,
    ScanResult,
    ScanStatus,
    Severity,
)
from chaos_kitten.reporting import render
from chaos_kitten.reporting.markdown import (
    MAX_MARKDOWN_CHARS,
    format_duration,
    md_code,
    md_fence,
    md_inline,
)
from tests.reporting.samples import REAL_PASSWORD, REAL_SESSION, REAL_TOKEN


def md_of(result: ScanResult, **kw: object) -> str:
    out = render(result, "markdown", **kw)  # type: ignore[arg-type]
    assert isinstance(out, str)
    return out


def junit_of(result: ScanResult, **kw: object) -> ET.Element:
    out = render(result, "junit", **kw)  # type: ignore[arg-type]
    assert isinstance(out, str)
    assert out.startswith('<?xml version="1.0" encoding="UTF-8"?>')
    return ET.fromstring(out.encode("utf-8"))


# ------------------------------------------------------------------- markdown


def test_markdown_summary(result: ScanResult) -> None:
    md = md_of(result)
    assert md.startswith("## 🐾 Chaos Kitten security report")
    assert "| 🔴 Critical | 2 |" in md and "| **Total** | **16** |" in md
    assert "| 1 | 🔴 Critical | certain | OS command injection |" in md
    assert md.count("<details>") == md.count("</details>")
    assert "```bash\ncurl " in md
    assert "Knocked over by [Chaos Kitten]" in md
    assert "> [!WARNING]" in md
    for secret in (REAL_PASSWORD, REAL_SESSION, REAL_TOKEN):
        assert secret not in md


def test_markdown_tables_have_one_row_per_entry(result: ScanResult) -> None:
    lines = md_of(result).splitlines()
    for label in ("Target", "Endpoints", "Requests", "Scan ID"):
        assert sum(ln.startswith(f"| **{label}** |") for ln in lines) == 1, label
    header = next(i for i, ln in enumerate(lines) if ln.startswith("| # |"))
    row = next(ln for ln in lines[header:] if ln.startswith("| 1 |"))
    assert row.count(" | ") == lines[header].count(" | ")


def test_markdown_prose_keeps_spacing_around_code(result: ScanResult) -> None:
    assert "The <code>host</code> field is passed to a shell." in md_of(result)


def test_markdown_empty_and_failed(clean_result: ScanResult) -> None:
    md = md_of(clean_result)
    assert "No vases were harmed" in md and "nothing to knock over" in md
    failed = md_of(
        clean_result.model_copy(update={"status": ScanStatus.FAILED, "errors": ["x"]})
    )
    assert "coverage may be partial" in failed and "> [!CAUTION]" in failed


def test_markdown_escapes_hostile_content(evil_result: ScanResult) -> None:
    md = md_of(evil_result)
    outside_fences = re.sub(r"(`{3,})[a-z]*\n.*?\n\1", "", md, flags=re.S)
    for marker in ("<script>", "<img", "<svg", "<iframe", "<b>", "](javascript:"):
        assert marker not in outside_fences, marker
    assert "@octocat" not in md and "&#64;octocat" in md
    # Every code fence opened is closed: fences are longer than any backtick run.
    fences = re.findall(r"^(`{3,})", md, flags=re.M)
    assert len(fences) % 2 == 0
    assert "````" in md  # payload contains ``` so its fence had to grow


def test_markdown_is_size_capped(result: ScanResult) -> None:
    base = result.findings[2]
    many = [
        base.model_copy(update={"id": f"id{i}", "path": f"/api/v1/x{i}/{{id}}"})
        for i in range(400)
    ]
    md = md_of(result.model_copy(update={"findings": many}))
    assert len(md) <= MAX_MARKDOWN_CHARS
    assert "more finding(s) not detailed here" in md
    assert md.count("<details>") == md.count("</details>")


def test_markdown_helpers() -> None:
    assert md_inline("a|b*c_d [x](y) <s> @me") == (
        "a\\|b\\*c\\_d \\[x\\]\\(y\\) &lt;s&gt; &#64;me"
    )
    assert md_code("a|b<c>") == "<code>a&#124;b&lt;c&gt;</code>"
    assert md_fence("x ``` y", "http").startswith("````http\n")
    assert md_fence("plain") == "```\nplain\n```"
    assert format_duration(5.25) == "5.2s" and format_duration(84.2) == "1m 24s"
    assert format_duration(3_700) == "1h 01m"


# ---------------------------------------------------------------------- junit


def test_junit_structure(result: ScanResult) -> None:
    root = junit_of(result)
    assert root.tag == "testsuites"
    suites = {s.get("name"): s for s in root.findall("testsuite")}
    categories = {f.category for f in result.findings}
    assert categories <= set(suites)
    assert "coverage" in suites and "scan" in suites
    total = sum(int(s.get("tests", "0")) for s in suites.values())
    assert int(root.get("tests", "-1")) == total
    for suite in suites.values():
        cases = suite.findall("testcase")
        assert int(suite.get("tests", "-1")) == len(cases)
        assert int(suite.get("failures", "-1")) == len(
            [c for c in cases if c.find("failure") is not None]
        )
        assert int(suite.get("skipped", "-1")) == len(
            [c for c in cases if c.find("skipped") is not None]
        )


def test_junit_failures_by_severity(result: ScanResult) -> None:
    root = junit_of(result)
    failures = root.findall(".//failure")
    non_info = [f for f in result.findings if f.severity != Severity.INFO]
    assert len(failures) == len(non_info)  # info findings pass by default
    msgs = [f.get("message", "") for f in failures]
    assert "[CRITICAL/certain] OS command injection" in msgs
    cmdi = next(f for f in failures if "OS command injection" in f.get("message", ""))
    assert "curl " in (cmdi.text or "") and "Remediation:" in (cmdi.text or "")
    strict = junit_of(result, junit_fail_on="high")
    assert len(strict.findall(".//failure")) == sum(
        1 for f in result.findings if f.severity >= Severity.HIGH
    )


def test_junit_coverage_and_skips(result: ScanResult) -> None:
    root = junit_of(result)
    cov = next(s for s in root.findall("testsuite") if s.get("name") == "coverage")
    names = [c.get("name") for c in cov.findall("testcase")]
    assert "GET /api/v1/products/{id}" in names  # clean endpoint passes
    assert "POST /api/v1/tools/ping" not in names  # reported in its category suite
    skipped = cov.findall(".//skipped")
    assert [s.get("message") for s in skipped] == [
        "destructive method (non-destructive mode)"
    ]


def test_junit_scan_status(result: ScanResult) -> None:
    incomplete = junit_of(result.model_copy(update={"status": ScanStatus.INCOMPLETE}))
    scan = next(s for s in incomplete.findall("testsuite") if s.get("name") == "scan")
    assert scan.find(".//failure") is not None
    failed = junit_of(
        result.model_copy(update={"status": ScanStatus.FAILED, "errors": ["auth"]})
    )
    scan = next(s for s in failed.findall("testsuite") if s.get("name") == "scan")
    err = scan.find(".//error")
    assert err is not None and "auth" in (err.text or "")
    assert failed.get("errors") == "1"


def test_junit_hostile_content_round_trips_as_text(evil_result: ScanResult) -> None:
    root = junit_of(evil_result)  # parses: control chars / surrogates removed
    failure = root.find(".//failure")
    assert failure is not None
    assert "<img src=x onerror=alert(8)>" in failure.get("message", "")
    assert "\x00" not in (failure.text or "")


def test_junit_empty(clean_result: ScanResult) -> None:
    root = junit_of(clean_result)
    assert root.get("failures") == "0"
    assert int(root.get("tests", "0")) == len(clean_result.coverage) + 1


def test_junit_case_names_include_parameter() -> None:
    f = Finding(
        rule_id="sqli.error",
        title="SQLi",
        category="injection",
        severity=Severity.HIGH,
        confidence=Confidence.FIRM,
        method="get",
        path="/u",
        parameter="id",
        evidence=Evidence(summary="s"),
    )
    root = junit_of(ScanResult(id="s", target="https://a.example", findings=[f]))
    case = root.find(".//testcase[@classname='chaos_kitten.sqli.error']")
    assert case is not None and case.get("name") == "GET /u [id]"


def test_reports_link_to_the_project_repository(result: ScanResult) -> None:
    """The footer / tool metadata point at the canonical repository."""
    canonical = "https://github.com/Last-Neuron/chaos-kitten"
    assert canonical in render(result, "markdown")
    assert canonical in str(render(result, "sarif"))
    assert canonical in str(render(result, "html"))
    for fmt in ("markdown", "sarif", "html"):
        owners = set(
            re.findall(r"github\.com/([\w.-]+)/chaos-kitten", str(render(result, fmt)))
        )
        assert owners == {"Last-Neuron"}, (fmt, owners)
