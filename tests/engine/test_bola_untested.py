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
    assert "accepts their credentials" in result.untested(blocking=True)[0][1].reason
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


# ------------------------------------------- found in review before the release

Rows = list[dict[str, Any]]
PRIVATE = {"id": 11, "text": "a private diary of asha"}
TEAM = {"id": 12, "text": "the handbook of the team"}


def item_path(path: str, *names: str) -> dict[str, Any]:
    parameters = [{**ORDER_ID, "name": n, "schema": {"type": "string"}} for n in names]
    return {path: {"parameters": parameters, "get": OK}}


def small_api(
    lists: dict[str, dict[str, Rows]],
    items: dict[str, dict[str, Any]],
    *,
    me: dict[str, Any] | None = None,
    anonymous: tuple[str, ...] = (),
    envelope: bool = False,
    unknown: httpx.Response | None = None,
) -> Any:
    """``lists[path][user]`` and ``items[path]``: every user reads every item."""
    users = {"asha-token": "asha", "ben-token": "ben"}
    seen: list[tuple[str, str | None]] = []
    count = iter(range(10**6))

    async def api(request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who, path = users.get(token), request.url.path
        seen.append((path, who))
        if who is None and path not in anonymous:
            return json_response({"detail": "Unknown token"}, 401)
        if who == "ben" and unknown is not None:
            return unknown
        if path == "/me" and me is not None:
            return json_response(me[who or ""])
        found: Any = (
            lists[path].get(who or "", []) if path in lists else items.get(path)
        )
        if found is None:
            return json_response({"detail": "Not found"}, 404)
        if envelope and path in items:
            found = {"request_id": f"{next(count):032x}", "data": found}
        return json_response(found)

    api.seen = seen  # type: ignore[attr-defined]
    return api


async def scan_paths(
    tmp_path: Path, api: Any, *paths: dict[str, Any], secure: bool = True, **config: Any
) -> ScanResult:
    spec = {**SPEC, "paths": {k: v for p in paths for k, v in p.items()}}
    if not secure:
        spec = {k: v for k, v in spec.items() if k not in ("security", "components")}
    auth = {
        "identities": {
            "default": {"type": "bearer", "token": "asha-token"},
            "user_b": {"type": "bearer", "token": "ben-token"},
        }
    }
    scan_config = {"profiles": ["bola"], **config.pop("scan", {})}
    engine = ScanEngine(
        make_config(
            target={"base_url": TARGET, "spec": write_spec(tmp_path, spec)},
            auth=auth,
            scan=scan_config,
            **config,
        ),
        executor_factory=factory_for(api),
        persist=False,
    )
    return await engine.run()


ME_PATH = {"/me": {"get": OK}}
NAMES = {"asha": {"username": "asha"}, "ben": {"username": "ben"}}
ORDER_ITEMS = {f"/orders/{k}": v for k, v in ORDERS.items()}
ORDER_LISTS = {"/orders": {"asha": [ORDERS[1041]], "ben": [ORDERS[1042]]}}
ORDER_PATHS = ({"/orders": {"get": OK}}, item_path("/orders/{order_id}", "order_id"))


def gate(result: ScanResult) -> ExitCode:
    return scan_exit_code(result, Severity.HIGH)


async def test_an_order_that_anyone_reads_without_signing_in(tmp_path: Path) -> None:
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES, anonymous=("/orders/1041",))
    result = await scan_paths(tmp_path, api, ME_PATH, *ORDER_PATHS)
    rules = {(f.rule_id, f.endpoint) for f in result.findings}
    assert ("auth.missing", "GET /orders/{order_id}") in rules
    assert gate(result) is ExitCode.FINDINGS


async def test_a_shared_object_does_not_settle_the_doubt_about_another(
    tmp_path: Path,
) -> None:
    api = small_api(
        {"/docs": {"asha": [PRIVATE, TEAM], "ben": [TEAM]}},
        {"/docs/11": PRIVATE, "/docs/12": TEAM},
        me=NAMES,
    )
    docs = ({"/docs": {"get": OK}}, item_path("/docs/{doc_id}", "doc_id"))
    result = await scan_paths(tmp_path, api, ME_PATH, *docs)
    assert bola(result) == [("medium", "tentative")]
    assert gate(result) is ExitCode.INCOMPLETE


async def test_objects_below_a_shared_one_are_judged_by_their_own_page(
    tmp_path: Path,
) -> None:
    rows = {k: {"id": k, "address": ORDERS[k]["address"]} for k in ORDERS}
    api = small_api(
        {
            "/shops": {u: [{"id": 5, "name": "Shop five"}] for u in ("asha", "ben")},
            "/shops/5/orders": {"asha": [rows[1041]], "ben": [rows[1042]]},
        },
        {f"/shops/5/orders/{k}": v for k, v in rows.items()},
        me=NAMES,
    )
    result = await scan_paths(
        tmp_path,
        api,
        ME_PATH,
        {"/shops": {"get": OK}},
        item_path("/shops/{shop_id}/orders", "shop_id"),
        item_path("/shops/{shop_id}/orders/{order_id}", "shop_id", "order_id"),
    )
    keys = [k for k, _ in result.untested(blocking=True)]
    assert "GET /shops/{shop_id}/orders/{order_id}" in keys
    assert gate(result) is ExitCode.INCOMPLETE


async def test_a_list_that_shows_everybodys_orders_is_not_called_shared(
    tmp_path: Path,
) -> None:
    every = list(ORDERS.values())
    api = small_api({"/orders": {"asha": every, "ben": every}}, ORDER_ITEMS)
    result = await scan_paths(tmp_path, api, *ORDER_PATHS)
    assert "the list shows too much" in result.untested(blocking=True)[0][1].reason


async def test_two_tokens_of_one_account(tmp_path: Path) -> None:
    mine = [ORDERS[1041]]
    api = small_api(
        {"/orders": {"asha": mine, "ben": mine}},
        ORDER_ITEMS,
        me={"asha": NAMES["asha"], "ben": NAMES["asha"]},
    )
    result = await scan_paths(tmp_path, api, ME_PATH, *ORDER_PATHS)
    assert "same account" in result.untested(blocking=True)[0][1].reason


@pytest.mark.parametrize("stateful", [False, True])
@pytest.mark.parametrize("status", [302, 400, 403, 404])
async def test_an_unknown_second_user_never_counts_as_refused(
    tmp_path: Path, status: int, stateful: bool
) -> None:
    refused = httpx.Response(status, text="{}", headers={"location": "/login"})
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES, unknown=refused)
    result = await scan_paths(
        tmp_path, api, ME_PATH, *ORDER_PATHS, scan={"stateful": stateful}
    )
    assert gate(result) is ExitCode.INCOMPLETE


async def test_a_request_id_in_the_answer_hides_nothing(tmp_path: Path) -> None:
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES, envelope=True)
    result = await scan_paths(tmp_path, api, ME_PATH, *ORDER_PATHS)
    assert bola(result) == [("high", "firm")]


async def test_public_objects_with_a_request_id_are_no_alarm(tmp_path: Path) -> None:
    rows = [{"id": 7, "name": "Blue mug"}, {"id": 8, "name": "Red mug"}]
    everyone = {"asha": rows, "ben": rows, "": rows}
    items = {f"/products/{r['id']}": r for r in rows}
    api = small_api(
        {"/products": everyone}, items, envelope=True, anonymous=("/products", *items)
    )
    products = (
        {"/products": {"get": OK}},
        item_path("/products/{product_id}", "product_id"),
    )
    result = await scan_paths(tmp_path, api, *products)
    assert bola(result) == [] and result.untested(blocking=True) == []


async def test_who_wrote_an_object_does_not_make_it_private(tmp_path: Path) -> None:
    """Events near each user, written by other people, that everybody may read."""
    events = {
        n: {"id": n, "created_by": "carol" if n < 3 else "dev"} for n in range(1, 5)
    }
    api = small_api(
        {"/events": {"asha": [events[1], events[2]], "ben": [events[3], events[4]]}},
        {f"/events/{n}": e for n, e in events.items() if n > 1},
        me=NAMES,
    )
    paths = ({"/events": {"get": OK}}, item_path("/events/{event_id}", "event_id"))
    result = await scan_paths(tmp_path, api, ME_PATH, *paths)
    assert ("high", "firm") not in bola(result)
    assert gate(result) is ExitCode.INCOMPLETE


async def test_a_spec_without_security_and_an_unusual_id_name(tmp_path: Path) -> None:
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES)
    paths = (
        {"/orders": {"get": OK}},
        item_path("/orders/{orderNumber}", "orderNumber"),
    )
    result = await scan_paths(tmp_path, api, ME_PATH, *paths, secure=False)
    assert bola(result) == [("high", "firm")]


async def test_an_excluded_who_am_i_endpoint_is_never_called(tmp_path: Path) -> None:
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES)
    excluded = {"exclude_endpoints": ["GET /me"]}
    await scan_paths(tmp_path, api, ME_PATH, *ORDER_PATHS, scan=excluded)
    assert "/me" not in {path for path, _ in api.seen}


async def test_endpoints_filter_still_lets_the_check_look_things_up(
    tmp_path: Path,
) -> None:
    """``-e 'GET /orders/*'`` picks what is tested, not what may be read."""
    api = small_api(ORDER_LISTS, ORDER_ITEMS, me=NAMES)
    only = {"include_endpoints": ["GET /orders/*"]}
    result = await scan_paths(tmp_path, api, ME_PATH, *ORDER_PATHS, scan=only)
    assert bola(result) == [("high", "firm")]


async def test_a_huge_list_does_not_stall_the_scan(tmp_path: Path) -> None:
    import time

    junk = {f"k{n}": n for n in range(400)}
    rows = [{"id": n, **junk} for n in range(1, 200)]
    item = {"id": 5, **{f"n{i}": {"owner": f"user{i}"} for i in range(300)}}
    api = small_api(
        {"/orders": {"asha": rows, "ben": rows[100:]}},
        {f"/orders/{n}": {**item, "id": n} for n in range(1, 200)},
    )
    started = time.process_time()
    result = await scan_paths(tmp_path, api, *ORDER_PATHS)
    assert time.process_time() - started < 10  # it was minutes
    assert gate(result) is ExitCode.INCOMPLETE
