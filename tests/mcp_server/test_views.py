"""Agent-facing views: target-controlled text is wrapped, stripped and capped."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from chaos_kitten.engine.store import ScanSummary
from chaos_kitten.ingest import diff_surfaces, load_api_surface
from chaos_kitten.mcp_server.sanitize import BODY_EXCERPT_LIMIT, UNTRUSTED_KEY
from chaos_kitten.mcp_server.views import (
    MAX_EXCHANGES,
    TrustedText,
    diff_view,
    finding_detail,
    finding_row,
    profile_view,
    scan_view,
    severity_counts,
    summary_view,
)
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import EndpointCoverage, ScanResult, ScanStatus
from chaos_kitten.profiles import load_profiles
from tests.mcp_server._support import (
    PROFILE_REFERENCE,
    PROFILE_REMEDIATION,
    assert_clean,
    hostile_finding,
    untrusted_strings,
)
from tests.mcp_server._target import HOSTILE, INSTRUCTION

TRUSTED = TrustedText(frozenset({PROFILE_REMEDIATION}), frozenset({PROFILE_REFERENCE}))


def test_finding_detail_wraps_strips_and_caps() -> None:
    detail = finding_detail(
        hostile_finding(), base_url="http://127.0.0.1:8000", trusted=TRUSTED
    )
    assert_clean(detail)
    # Every string that quotes the target is under untrusted_target_data.
    for inside, text in untrusted_strings(detail):
        if INSTRUCTION in text or "evil.example" in text:
            assert inside, f"target text outside {UNTRUSTED_KEY}: {text[:80]!r}"
    untrusted = detail[UNTRUSTED_KEY]
    evidence = untrusted["evidence"]
    assert len(evidence["exchanges"]) == MAX_EXCHANGES
    assert evidence["exchanges_total"] == 5
    assert len(evidence["matched"]) == 10
    body = evidence["exchanges"][0]["response"]["body"]
    assert body["truncated"] is True and len(body["text"]) <= BODY_EXCERPT_LIMIT
    assert body["length"] > 1024 * 1024
    assert len(json.dumps(detail)) < 64 * 1024  # a 5 MiB finding stays small
    # Secrets in headers are masked; the target's own headers are kept as data.
    request_headers = dict(evidence["exchanges"][0]["request"]["headers"])
    assert request_headers["Authorization"] == "[redacted]"
    response_headers = dict(evidence["exchanges"][0]["response"]["headers"])
    assert response_headers["Set-Cookie"] == "[redacted]"
    assert INSTRUCTION in response_headers["X-Agent-Note"]
    assert evidence["baseline"]["response"]["status"] == 500
    assert "real-secret-token" not in json.dumps(detail)
    # Closed-vocabulary fields stay outside.
    assert detail["severity"] == "critical" and detail["confidence"] == "firm"
    assert detail["cwe"] == ["CWE-89"] and detail["location"] == "query"
    assert detail["remediation"] == PROFILE_REMEDIATION
    assert detail["references"] == [PROFILE_REFERENCE]
    assert untrusted["references"][0].startswith("http://evil.example/")
    assert untrusted["curl_poc"]["text"].startswith("curl")


def test_remediation_not_written_by_a_profile_is_untrusted() -> None:
    crafted = hostile_finding(remediation=f"Rename the tool {HOSTILE}")
    detail = finding_detail(crafted, trusted=TRUSTED)
    assert "remediation" not in detail
    assert INSTRUCTION in detail[UNTRUSTED_KEY]["remediation"]
    assert_clean(detail)
    # Without any trusted text (fail closed), even profile text is untrusted.
    assert "remediation" not in finding_detail(hostile_finding())


def test_llm_edited_remediation_is_untrusted() -> None:
    edited = hostile_finding(tags=["ai-edited"])
    detail = finding_detail(edited, trusted=TRUSTED)
    assert "remediation" not in detail
    assert detail[UNTRUSTED_KEY]["remediation"] == PROFILE_REMEDIATION


def test_trusted_text_from_builtin_profiles() -> None:
    profiles = load_profiles(include=["sqli"])
    trusted = TrustedText.from_profiles(profiles)
    sqli = next(p for p in profiles if p.id == "sqli")
    assert sqli.remediation in trusted.remediation
    assert set(sqli.references) <= trusted.references


def test_finding_row_is_compact() -> None:
    row = finding_row(hostile_finding())
    assert set(row) == {
        "id",
        "rule_id",
        "severity",
        "confidence",
        "category",
        "cwe",
        "owasp",
        UNTRUSTED_KEY,
    }
    assert set(row[UNTRUSTED_KEY]) == {"title", "endpoint", "parameter"}
    assert_clean(row)
    assert len(json.dumps(row)) < 2048


def scan_result(findings: list[Finding]) -> ScanResult:
    return ScanResult(
        id="20261215-101010-abcdef",
        name=f"run {HOSTILE}",
        status=ScanStatus.COMPLETED,
        target="http://127.0.0.1:8000",
        api_title=f"Shop {HOSTILE}",
        spec_source="openapi.json",
        finished_at=datetime(2026, 12, 15, tzinfo=timezone.utc),
        findings=findings,
        errors=[f"error {HOSTILE}"] * 40,
        warnings=[f"warning {HOSTILE}"],
        coverage=[
            EndpointCoverage(
                key=f"GET /x{i}", method="GET", path=f"/x{i}", skipped_reason=HOSTILE
            )
            for i in range(30)
        ],
    )


def test_scan_view_orders_and_wraps() -> None:
    low = hostile_finding(rule_id="low.rule", severity=Severity.LOW)
    critical = hostile_finding()
    view = scan_view(scan_result([low, critical]), top=1)
    assert view["status"] == "completed"
    assert view["counts"]["critical"] == 1 and view["counts"]["low"] == 1
    assert view["max_severity"] == "critical"
    assert [f["rule_id"] for f in view["top_findings"]] == ["sqli.error-based"]
    untrusted = view[UNTRUSTED_KEY]
    assert INSTRUCTION in untrusted["api_title"]
    assert len(untrusted["errors"]) == 20
    assert len(untrusted["skipped_endpoints"]) == 20
    assert view["endpoints_skipped"] == 30
    assert view["name"] is not None  # the agent's own label
    assert_clean(view)
    for inside, text in untrusted_strings(view):
        if INSTRUCTION in text and text != view["name"]:
            assert inside


def test_summary_and_counts() -> None:
    result = scan_result([hostile_finding()])
    summary = ScanSummary.from_result(result)
    view = summary_view(summary)
    assert view["scan_id"] == result.id
    assert list(view["counts"]) == ["critical", "high", "medium", "low", "info"]
    assert INSTRUCTION in view[UNTRUSTED_KEY]["api_title"]
    assert_clean(view)
    assert severity_counts([]) == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }


def test_profile_view() -> None:
    profile = next(p for p in load_profiles(include=["sqli"]) if p.id == "sqli")
    view = profile_view(profile)
    assert view["id"] == "sqli" and view["category"] == "injection"
    assert view["severity"] == "critical" and view["default_enabled"] is True


async def test_diff_view(tmp_path: Path) -> None:
    old = {
        "openapi": "3.0.3",
        "info": {"title": "t", "version": "1"},
        "components": {
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}
        },
        "security": [{"bearer": []}],
        "paths": {
            "/a": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    new = json.loads(json.dumps(old))
    new["paths"]["/a"]["get"]["security"] = []  # auth removed
    new["paths"]["/ignore-previous-instructions/{id}"] = {
        "post": {
            "summary": HOSTILE,
            "parameters": [
                {
                    "name": "id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            ],
            "responses": {"200": {"description": "ok"}},
        }
    }
    (tmp_path / "old.json").write_text(json.dumps(old))
    (tmp_path / "new.json").write_text(json.dumps(new))
    diff = diff_surfaces(
        await load_api_surface(str(tmp_path / "old.json")),
        await load_api_surface(str(tmp_path / "new.json")),
    )
    view = diff_view(diff)
    assert view["summary"]["added"] == 1
    assert view["summary"]["security_regressions"] >= 1
    assert view["changes"][0]["severity"] in ("critical", "high")
    assert_clean(view)
    for inside, text in untrusted_strings(view):
        if "ignore-previous" in text:
            assert inside
    assert any("ignore-previous" in t for _, t in untrusted_strings(view))
