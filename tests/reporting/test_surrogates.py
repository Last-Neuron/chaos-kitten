"""Lone UTF-16 surrogates never break a report (they come from hostile targets
and from the fuzz phase's ``"\\ud800"`` payloads)."""

from __future__ import annotations

import json

import pytest

from chaos_kitten.models import (
    Evidence,
    Finding,
    JsonBody,
    RawBody,
    RequestSpec,
    ScanResult,
    Severity,
)
from chaos_kitten.models.common import Confidence
from chaos_kitten.reporting import render
from chaos_kitten.reporting._text import json_text
from chaos_kitten.reporting.poc import curl_command, serialize_spec_body
from tests.reporting.samples import make_exchange, sample_result

LONE = "\ud800"


def _finding_with_surrogates() -> Finding:
    escaped_body = '{"username": "\\ud800ck", "password": "hunter2-not-real"}'
    spec = RequestSpec(
        method="POST",
        path="/api/register",
        body=RawBody(content=escaped_body, content_type="application/json"),
    )
    exchange = make_exchange(
        "POST",
        "/api/register",
        req_body=escaped_body,
        status=500,
        reason="INTERNAL SERVER ERROR",
        # JSON-escaped surrogate in the response (decodes to a lone surrogate)
        resp_body='{"error": "bad \\ud800 input", "echo": "\\udc00"}',
        spec=spec,
        ex_id="ex-surrogate",
    )
    return Finding(
        rule_id="fuzz.unhandled-error",
        title="Unhandled server error",
        category="robustness",
        severity=Severity.LOW,
        confidence=Confidence.FIRM,
        method="POST",
        path="/api/register",
        parameter="username",
        payload=f"lone UTF-16 surrogate: {LONE}ck",
        evidence=Evidence(
            summary=f"surrogate {LONE} -> HTTP 500",
            matched=[f"bad {LONE}"],
            exchanges=[exchange],
        ),
    )


def test_json_text_falls_back_to_ascii_escapes() -> None:
    assert json_text({"a": "é"}) == '{"a": "é"}'
    text = json_text({"a": f"x{LONE}"})
    text.encode("utf-8")
    assert "\\ud800" in text
    assert json.loads(text) == {"a": f"x{LONE}"}


def test_poc_of_an_escaped_json_body_stays_encodable() -> None:
    """The redacted body is re-serialized: it must keep the ``\\ud800`` escape."""
    exchange = _finding_with_surrogates().evidence.exchanges[0]
    poc = curl_command(exchange)
    poc.encode("utf-8")
    assert "\\ud800ck" in poc
    assert "hunter2-not-real" not in poc  # the password field is still masked


def test_spec_body_serialization_with_a_lone_surrogate() -> None:
    body, ctype = serialize_spec_body(
        RequestSpec(method="POST", path="/x", body=JsonBody(value={"q": LONE}))
    )
    assert ctype == "application/json"
    assert body is not None
    body.encode("utf-8")
    assert json.loads(body) == {"q": LONE}


@pytest.mark.parametrize("fmt", ["html", "json", "markdown", "sarif", "junit"])
def test_every_format_renders_utf8_encodable_text(fmt: str) -> None:
    result = sample_result(findings=[_finding_with_surrogates()])
    out = render(result, fmt)
    assert isinstance(out, str)
    out.encode("utf-8")  # strict: no lone surrogates anywhere


def test_json_report_loads_back() -> None:
    result = sample_result(findings=[_finding_with_surrogates()])
    loaded = ScanResult.model_validate_json(render(result, "json"))
    assert loaded.findings[0].payload == "lone UTF-16 surrogate: \\ud800ck"
