"""SARIF 2.1.0: schema validity (official schema) and GitHub-relevant fields."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.models import ScanResult, ScanStatus, Severity
from chaos_kitten.reporting import build_sarif, prepare_result, render
from tests.reporting.samples import REAL_PASSWORD, REAL_SESSION, REAL_TOKEN

jsonschema = pytest.importorskip("jsonschema")

SCHEMA_PATH = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def validator() -> Any:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, format_checker=jsonschema.FormatChecker())


def sarif_of(result: ScanResult, **kw: Any) -> dict[str, Any]:
    text = render(result, "sarif", **kw)
    assert isinstance(text, str)
    data: dict[str, Any] = json.loads(text)
    return data


def assert_valid(validator: Any, doc: dict[str, Any]) -> None:
    errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


def test_sample_is_schema_valid(validator: Any, result: ScanResult) -> None:
    assert_valid(validator, sarif_of(result))


def test_empty_failed_and_hostile_are_schema_valid(
    validator: Any, clean_result: ScanResult, evil_result: ScanResult
) -> None:
    assert_valid(validator, sarif_of(clean_result))
    failed = clean_result.model_copy(
        update={"status": ScanStatus.FAILED, "errors": ["boom"]}
    )
    assert_valid(validator, sarif_of(failed))
    assert_valid(validator, sarif_of(evil_result))
    assert_valid(
        validator, sarif_of(evil_result, include_exchanges=False, include_poc=False)
    )


def test_rules(result: ScanResult) -> None:
    run = sarif_of(result)["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Chaos Kitten" and driver["semanticVersion"] == "1.0.0"
    rules = {r["id"]: r for r in driver["rules"]}
    assert len(rules) == len({f.rule_id for f in result.findings})
    sqli = rules["sqli.error"]
    assert sqli["name"] == "SqliError"
    assert sqli["shortDescription"]["text"] == "SQL injection (error-based)"
    assert sqli["fullDescription"]["text"]
    assert "parameterised queries" in sqli["help"]["text"]
    assert "**Remediation**" in sqli["help"]["markdown"]
    assert sqli["helpUri"].startswith("https://cheatsheetseries.owasp.org/")
    props = sqli["properties"]
    assert props["security-severity"] == "8.0"
    float(props["security-severity"])  # numeric string, as GitHub requires
    assert props["precision"] == "high"
    assert "external/cwe/cwe-089" in props["tags"] and "security" in props["tags"]
    assert "API8:2023" in props["tags"]
    assert sqli["defaultConfiguration"]["level"] == "error"
    assert rules["cmdi.output"]["properties"]["security-severity"] == "9.5"
    assert rules["cmdi.output"]["properties"]["precision"] == "very-high"
    assert rules["rate_limit.missing"]["properties"]["precision"] == "medium"
    assert rules["banner.server_version"]["defaultConfiguration"]["level"] == "note"


def test_results(result: ScanResult) -> None:
    run = sarif_of(result)["runs"][0]
    results = run["results"]
    assert len(results) == len(result.findings)
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    by_id = {f.id: f for f in result.findings}
    for res in results:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        fid = res["partialFingerprints"]["chaosKittenFindingId/v1"]
        finding = by_id[fid]
        assert res["properties"]["confidence"] == finding.confidence.value
        assert res["properties"]["endpoint"] == (finding.endpoint or "scan-wide")
        assert res["message"]["text"].startswith(finding.title)
        assert res["level"] in ("error", "warning", "note")
    levels = {res["ruleId"]: res["level"] for res in results}
    assert levels["xss.reflected"] == "warning" and levels["cmdi.output"] == "error"


def test_physical_location_for_local_spec(result: ScanResult) -> None:
    run = sarif_of(result)["runs"][0]
    loc = run["results"][0]["locations"][0]
    art = loc["physicalLocation"]["artifactLocation"]
    assert art == {"uri": "examples/demo_api/openapi.yaml", "uriBaseId": "%SRCROOT%"}
    assert loc["physicalLocation"]["region"]["startLine"] == 1
    assert loc["logicalLocations"][0]["name"] == "POST /api/v1/tools/ping"
    assert run["artifacts"][0]["location"] == art


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("/abs/specs/api.json", {"uri": "file:///abs/specs/api.json"}),
        ("C:\\specs\\api.yaml", {"uri": "file:///C:/specs/api.yaml"}),
        ("file:///x/api.yaml", {"uri": "file:///x/api.yaml"}),
        (
            "./specs/my api.yaml",
            {"uri": "specs/my%20api.yaml", "uriBaseId": "%SRCROOT%"},
        ),
    ],
)
def test_spec_source_variants(
    result: ScanResult, source: str, expected: dict[str, str]
) -> None:
    run = sarif_of(result.model_copy(update={"spec_source": source}))["runs"][0]
    assert (
        run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        == expected
    )


@pytest.mark.parametrize("source", ["https://api.example/openapi.json", None, "  "])
def test_logical_location_only_for_remote_or_missing_spec(
    validator: Any, result: ScanResult, source: str | None
) -> None:
    doc = sarif_of(result.model_copy(update={"spec_source": source}))
    assert_valid(validator, doc)
    for res in doc["runs"][0]["results"]:
        (loc,) = res["locations"]
        assert "physicalLocation" not in loc
        assert loc["logicalLocations"][0]["kind"] == "resource"


def test_spec_text_points_at_the_operation(result: ScanResult) -> None:
    spec_text = "\n".join(
        [
            "openapi: 3.0.3",
            "paths:",
            "  /api/v1/users/{id}:",
            "    patch:",
            "      summary: update",
            "    get:",
            "      summary: read",
            "  /api/v1/tools/ping:",
            "    post:",
            "      summary: ping",
        ]
    )
    run = sarif_of(result, spec_text=spec_text)["runs"][0]
    lines = {
        r["ruleId"]: r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in run["results"]
    }
    assert lines["sqli.error"] == 6
    assert lines["cmdi.output"] == 9
    assert lines["headers.security_missing"] == 1  # scan-wide


def test_json_spec_text_lookup(result: ScanResult) -> None:
    spec = json.dumps({"paths": {"/api/v1/tools/ping": {"post": {}}}}, indent=2)
    run = sarif_of(result, spec_text=spec)["runs"][0]
    first = run["results"][0]
    assert first["ruleId"] == "cmdi.output"
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] == 4


def test_web_request_and_response_are_masked(result: ScanResult) -> None:
    text = render(result, "sarif")
    assert isinstance(text, str)
    for secret in (REAL_PASSWORD, REAL_SESSION, REAL_TOKEN):
        assert secret not in text
    res = next(
        r
        for r in json.loads(text)["runs"][0]["results"]
        if r["ruleId"] == "cmdi.output"
    )
    assert res["webRequest"]["method"] == "POST"
    assert res["webRequest"]["target"].endswith("/api/v1/tools/ping")
    assert res["webResponse"]["statusCode"] == 200
    assert "ck1337" in res["webResponse"]["body"]["text"]
    assert "CHAOS_TOKEN" in res["properties"]["poc"]


def test_options_drop_evidence_and_poc(result: ScanResult) -> None:
    for res in sarif_of(result, include_exchanges=False, include_poc=False)["runs"][0][
        "results"
    ]:
        assert "webRequest" not in res and "webResponse" not in res
        assert "poc" not in res["properties"]


def test_invocation_and_automation(result: ScanResult) -> None:
    run = sarif_of(result)["runs"][0]
    inv = run["invocations"][0]
    assert inv["executionSuccessful"] is True
    assert inv["startTimeUtc"] == "2026-12-08T06:53:00Z"
    assert inv["endTimeUtc"].startswith("2026-12-08T06:54:24")
    notes = inv["toolExecutionNotifications"]
    assert {n["level"] for n in notes} == {"warning"}
    assert (
        run["automationDetails"]["id"]
        == "chaos-kitten/api.petshop.example/20261208-065300-ab12cd"
    )
    assert run["properties"]["riskScore"] > 75


def test_incomplete_scan_is_not_successful(result: ScanResult) -> None:
    doc = sarif_of(
        result.model_copy(
            update={"status": ScanStatus.INCOMPLETE, "errors": ["budget"]}
        )
    )
    inv = doc["runs"][0]["invocations"][0]
    assert inv["executionSuccessful"] is False
    assert {"level": "error", "message": {"text": "budget"}} in inv[
        "toolExecutionNotifications"
    ]


def test_hostile_identifiers_are_sanitised_where_it_matters(
    evil_result: ScanResult,
) -> None:
    doc = build_sarif(prepare_result(evil_result))
    run = doc["runs"][0]
    assert run["automationDetails"]["id"].count("/") == 2
    assert "<" not in run["automationDetails"]["id"]
    res = run["results"][0]
    assert "\u202e" not in res["message"]["text"]
    assert "javascript:" not in json.dumps(
        run["tool"]["driver"]["rules"][0].get("helpUri", "")
    )
    md = run["tool"]["driver"]["rules"][0]["help"]["markdown"]
    assert "<script>" not in md and "](javascript:" not in md
    assert "<https://ok.example/ref?a=%3Cb%3E>" in md


def test_min_confidence_filters_results(result: ScanResult) -> None:
    doc = sarif_of(result, min_confidence="certain")
    assert {r["properties"]["confidence"] for r in doc["runs"][0]["results"]} == {
        "certain"
    }


def test_security_severity_mapping() -> None:
    from chaos_kitten.reporting.sarif import sarif_level, security_severity

    assert [security_severity(s) for s in Severity] == [
        "0.0",
        "3.0",
        "5.5",
        "8.0",
        "9.5",
    ]
    assert [sarif_level(s) for s in Severity] == [
        "note",
        "note",
        "warning",
        "error",
        "error",
    ]
