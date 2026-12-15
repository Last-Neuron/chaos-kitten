"""MCP tool findings are shown as ``POST /mcp · tool <name> [<argument>]``.

``Finding.path`` locates a finding about one MCP tool as
``/mcp#tool.<name>`` and the injection point as ``params.arguments.<arg>``:
exact and stable for ids, the dashboard and SARIF, but noisy to read. Every
human-facing output splits it into the endpoint, the tool and the argument;
machine-readable fields keep the full form.
"""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET

import pytest
from rich.console import Console

from chaos_kitten.cli.github import build_annotations
from chaos_kitten.cli.ui import finding_line, findings_table
from chaos_kitten.models import (
    EndpointCoverage,
    Evidence,
    Exchange,
    Finding,
    ParamLocation,
    ScanResult,
    ScanStatus,
    Severity,
)
from chaos_kitten.models.finding import location_label, mcp_location
from chaos_kitten.reporting import render
from chaos_kitten.reporting._exchange import exchange_text
from tests.reporting.samples import T0, make_exchange


@pytest.mark.parametrize(
    ("path", "parameter", "expected"),
    [
        (
            "/mcp#tool.lookup_order",
            "params.arguments.order_id",
            ("/mcp", "lookup_order", "order_id"),
        ),
        ("/mcp#tool.add_numbers", None, ("/mcp", "add_numbers", None)),
        (
            "https://tools.example/rpc#tool.ns/search",
            "params.arguments.q.term",
            ("https://tools.example/rpc", "ns/search", "q.term"),
        ),
        # Not an MCP tool location: unchanged.
        ("/mcp", "instructions", ("/mcp", None, "instructions")),
        ("/search", "params.arguments.x", ("/search", None, "params.arguments.x")),
        ("/graphql#query.user", "id", ("/graphql#query.user", None, "id")),
        (None, None, (None, None, None)),
        ("#tool.", "q", ("#tool.", None, "q")),
        # A parameter outside the arguments keeps its full name.
        ("/mcp#tool.x", "params.name", ("/mcp", "x", "params.name")),
    ],
)
def test_mcp_location(
    path: str | None,
    parameter: str | None,
    expected: tuple[str | None, str | None, str | None],
) -> None:
    assert mcp_location(path, parameter) == expected


def test_location_label() -> None:
    assert (
        location_label("post", "/mcp#tool.lookup_order", "params.arguments.order_id")
        == "POST /mcp · tool lookup_order [order_id]"
    )
    assert location_label("GET", "/search", "q") == "GET /search [q]"
    assert location_label(None, None) == ""
    assert location_label(None, "/mcp#tool.x") == "/mcp · tool x"


def _tool_finding() -> Finding:
    return Finding(
        rule_id="sqli.error",
        title="Error-based SQL injection (SQLite)",
        category="injection",
        severity=Severity.CRITICAL,
        method="POST",
        path="/mcp#tool.lookup_order",
        parameter="params.arguments.order_id",
        location=ParamLocation.BODY,
        evidence=Evidence(summary="SQLite error in the tool output"),
        remediation="Use parameterised queries.",
        detected_at=T0,
    )


def _server_finding() -> Finding:
    return Finding(
        rule_id="mcp.auth-missing",
        title="MCP endpoint does not require authentication",
        category="mcp",
        severity=Severity.HIGH,
        method="POST",
        path="/mcp",
        evidence=Evidence(summary="tools/list answered without credentials"),
        detected_at=T0,
    )


def _result() -> ScanResult:
    findings = [_tool_finding(), _server_finding()]
    coverage = [
        EndpointCoverage(key="POST /mcp", method="POST", path="/mcp", requests=9),
        EndpointCoverage(
            key="POST /mcp#tool.lookup_order",
            method="POST",
            path="/mcp",
            requests=24,
            findings=1,
        ),
        EndpointCoverage(
            key="POST /mcp#tool.get_weather", method="POST", path="/mcp", requests=43
        ),
        EndpointCoverage(
            key="POST /mcp#tool.purge_notes",
            method="POST",
            path="/mcp",
            skipped_reason="mcp tool may change state; use --allow-destructive",
        ),
    ]
    return ScanResult(
        id="20261215-120000-mcp001",
        status=ScanStatus.COMPLETED,
        target="http://127.0.0.1:5000",
        started_at=T0,
        finished_at=T0,
        findings=findings,
        coverage=coverage,
    )


def test_ids_and_machine_fields_keep_the_full_location() -> None:
    finding = _tool_finding()
    assert finding.endpoint == "POST /mcp#tool.lookup_order"
    data = json.loads(render(_result(), "json"))
    assert data["findings"][0]["path"] == "/mcp#tool.lookup_order"
    assert data["findings"][0]["parameter"] == "params.arguments.order_id"
    sarif = json.loads(render(_result(), "sarif"))
    first = sarif["runs"][0]["results"][0]
    logical = first["locations"][0]["logicalLocations"][0]
    assert logical["fullyQualifiedName"] == "POST /mcp#tool.lookup_order"
    assert "POST /mcp · tool lookup_order" in first["message"]["text"]
    assert "argument 'order_id'" in first["message"]["text"]


def test_html_report_shows_the_tool_and_the_argument() -> None:
    html = render(_result(), "html")
    assert '<span class="f-tool">· tool lookup_order</span>' in html
    assert '<span class="f-param">· body · order_id</span>' in html
    assert '<dt>MCP tool</dt><dd class="mono">lookup_order</dd>' in html
    # Coverage: one row per tool, each labelled with its tool and finding count.
    for tool in ("lookup_order", "get_weather", "purge_notes"):
        assert f'<span class="f-tool">· tool {tool}</span></td>' in html
    assert html.count('data-v="/mcp lookup_order POST"') == 1


def test_markdown_and_junit_show_the_tool() -> None:
    md = render(_result(), "markdown")
    assert "<code>POST /mcp · tool lookup_order</code>" in md
    assert "**MCP tool:** <code>lookup_order</code>" in md
    assert "**Parameter:** <code>body: order_id</code>" in md

    root = ET.fromstring(render(_result(), "junit"))
    names = [case.get("name") for case in root.iter("testcase")]
    assert "POST /mcp · tool lookup_order [body:order_id]" in names
    # Coverage cases are per tool, the tool with a finding is not repeated.
    assert "POST /mcp · tool get_weather" in names
    assert "POST /mcp · tool purge_notes" in names
    assert "POST /mcp · tool lookup_order" not in names
    assert len(names) == len(set(names))


def test_console_and_annotations_show_the_tool() -> None:
    out = io.StringIO()
    console = Console(file=out, width=160, color_system=None)
    console.print(finding_line(_tool_finding()))
    console.print(
        finding_line(
            {
                "severity": "high",
                "title": "t",
                "method": "POST",
                "path": "/mcp#tool.read_file",
                "parameter": "params.arguments.path",
            }
        )
    )
    console.print(findings_table([_tool_finding(), _server_finding()]))
    text = out.getvalue()
    assert "POST /mcp · tool lookup_order [order_id]" in text
    assert "POST /mcp · tool read_file [path]" in text
    assert "#tool." not in text

    lines = build_annotations(_result())
    assert any("POST /mcp · tool lookup_order (argument order_id)" in x for x in lines)


def _sse_exchange(body: str) -> Exchange:
    return make_exchange(
        "POST", "/mcp", resp_body=body, content_type="text/event-stream"
    )


def test_short_sse_streams_are_indented_and_stay_valid_streams() -> None:
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "result": {"content": [{"type": "text", "text": "unrecognized token"}]},
    }
    body = f"event: message\r\ndata: {json.dumps(message)}\r\n\r\n: ping\n"
    shown = exchange_text(_sse_exchange(body)).response
    assert shown is not None
    stream = shown.split("\n\n", 1)[1]
    assert 'data:   "jsonrpc": "2.0",' in stream
    assert ": ping" in stream
    # Joining the data lines gives back the same JSON-RPC message.
    data = "\n".join(
        line[len("data: ") :]
        for line in stream.splitlines()
        if line.startswith("data:")
    )
    assert json.loads(data) == message


def test_long_sse_streams_and_hidden_matches_stay_raw() -> None:
    deltas = "".join(
        f'data: {{"choices": [{{"delta": {{"content": "w{i} "}}}}]}}\n\n'
        for i in range(10)
    )
    shown = exchange_text(_sse_exchange(deltas)).response
    assert shown is not None and deltas.rstrip("\n") in shown
    escaped = 'data: {"text": "a\\u0027b"}\n\n'
    shown = exchange_text(_sse_exchange(escaped), focus=["\\u0027"]).response
    assert shown is not None and "\\u0027" in shown
