"""A whole scan of a small orders API: the planted bug, its safe twin, and
what every output says when the two-user test got no answer (issue #305)."""

from __future__ import annotations

import io
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest
from rich.console import Console

from chaos_kitten.accepted import AcceptedFinding, apply_accepted
from chaos_kitten.cli.exit_codes import ExitCode, scan_exit_code
from chaos_kitten.cli.summary import json_summary, quiet_line, render_summary
from chaos_kitten.compare import compare_scans
from chaos_kitten.engine.scanner import ScanEngine
from chaos_kitten.mcp_server.views import scan_view
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.reporting import render
from tests.engine._support import (
    TARGET,
    factory_for,
    json_response,
    make_config,
    write_spec,
)

SCHEMA = Path(__file__).parents[1] / "reporting/fixtures/sarif-schema-2.1.0.json"
ORDERS = {
    1041: {"id": 1041, "owner": "asha", "address": "12 Park Street"},
    1042: {"id": 1042, "owner": "ben", "address": "4 Lake Road"},
}
OK = {"responses": {"200": {"description": "ok"}}}
ORDER_ID = {"name": "order_id", "in": "path", "required": True}
SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Orders API", "version": "1"},
    "security": [{"bearer": []}],
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/me": {"get": OK},
        "/orders": {"get": OK},
        "/orders/{order_id}": {
            "parameters": [{**ORDER_ID, "schema": {"type": "integer"}}],
            "get": OK,
            "put": OK,
        },
    },
}


def orders_api(
    *, broken: bool, empty: bool = False, expired: bool = False, refuse: int = 404
) -> Any:
    users = (
        {"asha-token": "asha"}
        if expired
        else {"asha-token": "asha", "ben-token": "ben"}
    )

    async def api(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who = users.get(token)
        if who is None:
            return json_response({"detail": "Unknown token"}, 401)
        path = request.url.path
        if path == "/me":
            return json_response({"username": who})
        if path == "/orders":
            mine = [o for o in ORDERS.values() if o["owner"] == who and not empty]
            return json_response(mine)
        tail = path.rpartition("/")[2]
        order = ORDERS.get(int(tail)) if tail.isdigit() else None
        if order is None:
            return json_response({"detail": "No such order"}, 404)
        if order["owner"] != who and not broken:
            return json_response({"detail": "No such order"}, refuse)
        return json_response(order)

    return api


async def scan(tmp_path: Path, api: Any, **config: Any) -> ScanResult:
    auth = {
        "identities": {
            "default": {"type": "bearer", "token": "asha-token"},
            "user_b": {"type": "bearer", "token": "ben-token"},
        }
    }
    settings = {"scan": {"profiles": ["bola"]}, "auth": auth, **config}
    engine = ScanEngine(
        make_config(
            target={"base_url": TARGET, "spec": write_spec(tmp_path, SPEC)}, **settings
        ),
        executor_factory=factory_for(api),
        persist=False,
    )
    return await engine.run()


def bola(result: ScanResult) -> list[tuple[str, str]]:
    return [
        (f.severity.value, f.confidence.value)
        for f in result.findings
        if f.rule_id == "bola.cross_user"
    ]


async def test_planted_bug_fails_the_build_and_the_safe_twin_passes(
    tmp_path: Path,
) -> None:
    result = await scan(tmp_path, orders_api(broken=True))
    assert bola(result) == [("high", "firm")]
    assert result.untested(blocking=True) == []
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.FINDINGS

    result = await scan(tmp_path, orders_api(broken=False))
    assert bola(result) == []
    assert result.untested(blocking=True) == []
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.OK
    # The write is left out in safe mode: said, but no reason to fail.
    assert [(k, u.blocking) for k, u in result.untested()] == [
        ("PUT /orders/{order_id}", False)
    ]


@pytest.mark.parametrize("refuse", [401, 403, 404])
async def test_a_refusal_counts_when_the_second_user_can_sign_in(
    tmp_path: Path, refuse: int
) -> None:
    result = await scan(tmp_path, orders_api(broken=False, refuse=refuse))
    assert result.untested(blocking=True) == []


async def test_expired_credentials_of_the_second_user_are_not_a_pass(
    tmp_path: Path,
) -> None:
    result = await scan(tmp_path, orders_api(broken=True, expired=True))
    assert bola(result) == []
    assert "refused the credentials" in result.untested(blocking=True)[0][1].reason
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.INCOMPLETE


async def test_gate(tmp_path: Path) -> None:
    result = await scan(tmp_path, orders_api(broken=True, empty=True))
    assert bola(result) == []
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.INCOMPLETE
    assert scan_exit_code(result, None) is ExitCode.OK  # no gate was asked for
    assert scan_exit_code(result, Severity.HIGH, fail_on_untested=False) is ExitCode.OK
    # A finding is the stronger news.
    assert scan_exit_code(result, Severity.LOW) is ExitCode.FINDINGS


async def test_every_output_says_that_it_is_not_a_pass(tmp_path: Path) -> None:
    result = await scan(tmp_path, orders_api(broken=True, empty=True))
    result.findings = []
    key, why = "GET /orders/{order_id}", "GET /orders listed nothing"

    out = io.StringIO()
    console = Console(file=out, width=300)
    render_summary(console, result, reports={}, exit_code=3, fail_on=Severity.HIGH)
    text = out.getvalue()
    assert "This is not a pass" in text and key in text and why in text
    assert "exit 3: 1 endpoint(s) got no answer on BOLA" in text
    assert "1 endpoint(s) with no answer" in str(
        quiet_line(result, reports={}, exit_code=3)
    )

    summary = json_summary(
        result, reports={}, exit_code=3, data_dir=None, fail_on=Severity.HIGH
    )
    assert [(u["endpoint"], u["blocking"]) for u in summary["untested"]] == [
        (key, True),
        ("PUT /orders/{order_id}", False),
    ]

    html = str(render(result, "html"))
    assert "got no answer on broken object level authorization" in html
    assert "BOLA not tested" in html and "not a pass yet" in html

    markdown = str(render(result, "markdown"))
    assert "Not a pass: no answer on BOLA" in markdown and "not a pass yet" in markdown

    sarif = json.loads(str(render(result, "sarif")))
    jsonschema.validate(sarif, json.loads(SCHEMA.read_text(encoding="utf-8")))
    notes = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
    assert [(n["level"], n["descriptor"]["id"]) for n in notes] == [
        ("warning", "bola.not-tested"),
        ("note", "bola.not-tested"),
    ]
    assert key in notes[0]["message"]["text"] and why in notes[0]["message"]["text"]

    junit = ET.fromstring(str(render(result, "junit")))
    case = junit.find(f".//testcase[@name='{key} (BOLA)']")
    assert case is not None
    skipped = case.find("skipped")
    assert skipped is not None and why in skipped.get("message", "")

    view = scan_view(result)
    assert view["endpoints_without_answer"] == 1

    again = ScanResult.model_validate_json(result.model_dump_json())
    assert again.untested() == result.untested()


async def test_a_finding_that_could_not_be_tested_again_is_not_fixed(
    tmp_path: Path,
) -> None:
    old = await scan(tmp_path, orders_api(broken=True))
    new = await scan(tmp_path, orders_api(broken=True, empty=True))
    comparison = compare_scans(old, new)
    assert [f.rule_id for f in comparison.fixed] == []
    assert [
        (f.rule_id, "got no answer" in why) for f, why in comparison.not_tested
    ] == [("bola.cross_user", True)]


async def test_accepting_the_doubt_settles_it(tmp_path: Path) -> None:
    inner = orders_api(broken=True)

    async def no_owner(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/me":
            return json_response({"detail": "gone"}, 404)
        answer = await inner(request)
        data = answer.json()
        for row in data if isinstance(data, list) else [data]:
            row.pop("owner", None)
        return json_response(data, answer.status_code)

    result = await scan(tmp_path, no_owner)
    assert bola(result) == [("medium", "tentative")]
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.INCOMPLETE
    doubt = next(f for f in result.findings if f.rule_id == "bola.cross_user")
    apply_accepted(result, [AcceptedFinding(id=doubt.id, reason="shared price list")])
    assert scan_exit_code(result, Severity.HIGH) is ExitCode.OK


async def test_stateful_phase_answers_what_the_active_check_could_not(
    tmp_path: Path,
) -> None:
    """The object the stateful phase creates is as good as one from a list."""
    from chaos_kitten.engine.context import EngineContext
    from chaos_kitten.models.scan import EndpointCoverage, UntestedCheck

    ctx = EngineContext(
        scan_id="s",
        config=make_config(),
        result=ScanResult(id="s", target=TARGET),
        events=None,  # type: ignore[arg-type]
    )
    ctx.coverage["GET /a"] = EndpointCoverage(key="GET /a", method="GET", path="/a")
    item = UntestedCheck(check="bola", reason="no object")
    ctx.set_untested("GET /a", item)
    assert ctx.coverage["GET /a"].untested == [item]
    ctx.set_answered("GET /a", "bola")
    ctx.set_untested("GET /a", item)
    assert ctx.coverage["GET /a"].untested == []
