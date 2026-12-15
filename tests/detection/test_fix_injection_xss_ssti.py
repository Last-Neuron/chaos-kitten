"""Regression tests for stored XSS (new) and the SSTI evaluation oracle.

* stored XSS: an accepted write is followed by at most three same-origin GET
  requests (Location, same/parent collection, the created child) and is
  reported only when the canary markup is served unencoded as HTML;
* SSTI: a template-preview response that echoes the source next to the
  rendered result is still evaluation (the old ``payload in body`` skip missed
  it); a number that does not reproduce with fresh operands, a product buried
  in a longer digit run and a pure echo are not.
"""

from __future__ import annotations

import html
import json
import re
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from conftest import make_config, make_endpoint, point, profile, request_body_json

from chaos_kitten.detection.active.injection_markers import (
    _SSTI_SYNTAXES,
    SstiCheck,
    _product_pattern,
    ssti_payload,
)
from chaos_kitten.detection.active.xss import XssCheck
from chaos_kitten.detection.base import ActiveCheck, CheckContext
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import JsonBody, RequestSpec
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter

Handler = Callable[[httpx.Request], httpx.Response]


async def run_check(
    check: ActiveCheck,
    handler: Handler,
    *,
    endpoint: Endpoint,
    base_request: RequestSpec,
    point_: InjectionPoint,
    profile_id: str,
    surface: list[Endpoint] | None = None,
    intensity: str = "medium",
) -> list[Finding]:
    config = make_config()
    executor = HttpExecutor(config, transport=httpx.MockTransport(handler))
    await executor.__aenter__()
    try:
        ctx = CheckContext(
            config=config,
            surface=ApiSurface(endpoints=surface or [endpoint]),
            send=executor.send,
            intensity=intensity,  # type: ignore[arg-type]
        )
        ctx.baselines[endpoint.key] = await executor.send(base_request)
        prof = profile(profile_id)
        case = AttackCase(
            id="case-fix-xss-ssti",
            profile_id=prof.id,
            check=check.id,
            endpoint_key=endpoint.key,
            injection=point_,
            base_request=base_request,
        )
        return await check.run(case, endpoint, prof, ctx)
    finally:
        await executor.aclose()


def jresp(payload: Any, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        text=json.dumps(payload),
        headers={"content-type": "application/json", **headers},
    )


def hresp(body: str, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status, text=body, headers={"content-type": "text/html; charset=utf-8"}
    )


# ------------------------------------------------------------------ stored XSS

_POST_COMMENTS = make_endpoint("POST", "/comments")
_GET_COMMENTS = make_endpoint("GET", "/comments")
_GET_COMMENT = make_endpoint(
    "GET",
    "/comments/{commentId}",
    parameters=[
        Parameter(
            name="commentId", location="path", required=True, schema={"type": "string"}
        )
    ],
)
_COMMENT_BASE = RequestSpec(
    method="POST",
    path="/comments",
    body=JsonBody(value={"text": "hello", "author": "kit"}),
    identity=None,
)


class Board:
    """A tiny comment store: JSON API for writes, HTML pages for reads."""

    def __init__(
        self,
        *,
        escape: bool = False,
        page_json: bool = False,
        location: str | None = None,
    ) -> None:
        self.comments: list[str] = []
        self.escape = escape
        self.page_json = page_json
        self.location = location
        self.log: list[tuple[str, str]] = []

    def page(self, items: list[str]) -> httpx.Response:
        if self.page_json:
            return jresp({"comments": items})
        shown = [html.escape(c) if self.escape else c for c in items]
        return hresp(
            "<html><body><ul>"
            + "".join(f"<li>{c}</li>" for c in shown)
            + "</ul></body></html>"
        )

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.log.append((request.method, request.url.path))
        if request.method == "POST" and request.url.path == "/comments":
            text = str((request_body_json(request) or {}).get("text", ""))
            self.comments.append(text)
            cid = len(self.comments)
            headers = (
                {"location": self.location.format(id=cid)} if self.location else {}
            )
            return jresp({"id": cid, "status": "created"}, 201, **headers)
        if request.method == "GET" and request.url.path == "/comments":
            return self.page(self.comments)
        if request.method == "GET" and request.url.path.startswith("/comments/"):
            tail = request.url.path.rsplit("/", 1)[1]
            if tail.isdigit() and 0 < int(tail) <= len(self.comments):
                return self.page([self.comments[int(tail) - 1]])
            return jresp({"error": "not found"}, 404)
        return jresp({"error": "no route"}, 404)


async def _stored(board: Handler, surface: list[Endpoint]) -> list[Finding]:
    return await run_check(
        XssCheck(),
        board,
        endpoint=_POST_COMMENTS,
        base_request=_COMMENT_BASE,
        point_=point("body", "/text"),
        profile_id="xss",
        surface=surface,
    )


@pytest.mark.parametrize(
    ("location", "surface"),
    [
        (None, [_POST_COMMENTS, _GET_COMMENTS]),  # the collection page
        ("/comments/{id}", [_POST_COMMENTS]),  # Location of the created object only
        (None, [_POST_COMMENTS, _GET_COMMENT]),  # child page filled from the JSON id
    ],
    ids=["collection", "location", "created-child"],
)
async def test_stored_xss_true_positive(
    location: str | None, surface: list[Endpoint]
) -> None:
    board = Board(location=location)
    findings = await _stored(board, surface)
    assert [f.rule_id for f in findings] == ["xss.stored"]
    finding = findings[0]
    assert finding.confidence.value == "firm"
    write, page = finding.evidence.exchanges
    assert write.spec.method == "POST" and page.spec.method == "GET"


async def test_stored_xss_true_positive_on_put_with_shared_path_param() -> None:
    profiles: dict[str, str] = {"alice": "hi", "bob": "yo"}
    put = make_endpoint(
        "PUT",
        "/profiles/{user}",
        parameters=[
            Parameter(
                name="user", location="path", required=True, schema={"type": "string"}
            )
        ],
    )
    get = make_endpoint(
        "GET",
        "/profiles/{user}",
        parameters=[
            Parameter(
                name="user", location="path", required=True, schema={"type": "string"}
            )
        ],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        user = request.url.path.rsplit("/", 1)[1]
        if request.method == "PUT":
            profiles[user] = str((request_body_json(request) or {}).get("bio", ""))
            return jresp({"ok": True})
        return hresp(f"<h1>{user}</h1><p>{profiles.get(user, '')}</p>")

    findings = await run_check(
        XssCheck(),
        handler,
        endpoint=put,
        base_request=RequestSpec(
            method="PUT",
            path="/profiles/{user}",
            path_params={"user": "alice"},
            body=JsonBody(value={"bio": "hi"}),
            identity=None,
        ),
        point_=point("body", "/bio"),
        profile_id="xss",
        surface=[put, get],
    )
    assert [f.rule_id for f in findings] == ["xss.stored"]
    assert findings[0].evidence.exchanges[1].request is not None
    assert findings[0].evidence.exchanges[1].request.url.endswith("/profiles/alice")


@pytest.mark.parametrize(
    "board",
    [Board(escape=True), Board(page_json=True)],
    ids=["html-escaped-page", "json-page"],
)
async def test_stored_xss_no_fp_when_the_page_is_safe(board: Board) -> None:
    assert await _stored(board, [_POST_COMMENTS, _GET_COMMENTS, _GET_COMMENT]) == []


async def test_stored_xss_rejected_writes_send_no_follow_up() -> None:
    log: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        log.append(request.method)
        if request.method == "POST":
            text = str((request_body_json(request) or {}).get("text", ""))
            if "<" in text:
                return jresp({"error": "invalid characters"}, 400)
            return jresp({"id": 1}, 201)
        return hresp("<ul><li>hello</li></ul>")

    assert await _stored(handler, [_POST_COMMENTS, _GET_COMMENTS]) == []
    assert "GET" not in log


async def test_stored_xss_never_follows_a_cross_origin_location() -> None:
    hosts: list[str] = []
    board = Board(location="https://cdn.other.test/comments/{id}")

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return board(request)

    assert await _stored(handler, [_POST_COMMENTS]) == []
    assert set(hosts) == {"target.test"}


async def test_stored_xss_follow_ups_are_bounded_safe_gets() -> None:
    board = Board(page_json=True, location="/comments/{id}")
    delete = make_endpoint(
        "DELETE",
        "/comments/{commentId}",
        parameters=[
            Parameter(
                name="commentId",
                location="path",
                required=True,
                schema={"type": "string"},
            )
        ],
    )
    replies = make_endpoint(
        "GET",
        "/comments/{commentId}/replies",
        parameters=[
            Parameter(
                name="commentId",
                location="path",
                required=True,
                schema={"type": "string"},
            )
        ],
    )
    users = make_endpoint("GET", "/users")
    findings = await _stored(
        board, [_POST_COMMENTS, _GET_COMMENTS, _GET_COMMENT, delete, replies, users]
    )
    assert findings == []
    methods = {m for m, _ in board.log}
    assert methods <= {"POST", "GET"}
    gets = [p for m, p in board.log if m == "GET"]
    assert 1 <= len(gets) <= 3
    assert all(p == "/comments" or re.fullmatch(r"/comments/\d+", p) for p in gets)


# ------------------------------------------------------------------------ SSTI

_PREVIEW = make_endpoint("POST", "/templates/preview")
_PREVIEW_BASE = RequestSpec(
    method="POST",
    path="/templates/preview",
    body=JsonBody(value={"template": "Hello"}),
    identity=None,
)


def _evaluate(
    source: str, opening: str, closing: str, fmt: Callable[[int], str] = str
) -> str:
    pattern = re.compile(
        re.escape(opening) + r"\s*(\d+)\s*\*\s*(\d+)\s*" + re.escape(closing)
    )
    return pattern.sub(lambda m: fmt(int(m.group(1)) * int(m.group(2))), source)


async def _ssti(handler: Handler, intensity: str = "medium") -> list[Finding]:
    return await run_check(
        SstiCheck(),
        handler,
        endpoint=_PREVIEW,
        base_request=_PREVIEW_BASE,
        point_=point("body", "/template"),
        profile_id="ssti",
        intensity=intensity,
    )


def _template(request: httpx.Request) -> str:
    return str((request_body_json(request) or {}).get("template", ""))


@pytest.mark.parametrize("intensity", ["low", "medium"])
async def test_ssti_true_positive_when_the_source_is_echoed_next_to_the_result(
    intensity: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        source = _template(request)
        return jresp({"source": source, "rendered": _evaluate(source, "{{", "}}")})

    findings = await _ssti(handler, intensity)
    assert [f.rule_id for f in findings] == ["ssti.evaluated"]
    assert findings[0].payload is not None and findings[0].payload.startswith("{{")
    assert len(findings[0].evidence.exchanges) == 2


async def test_ssti_true_positive_on_freemarker_with_grouped_numbers() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        source = _template(request)
        return hresp(
            "<p>" + _evaluate(source, "${", "}", fmt=lambda n: f"{n:,}") + "</p>"
        )

    findings = await _ssti(handler)
    assert [f.rule_id for f in findings] == ["ssti.evaluated"]
    assert findings[0].payload is not None and findings[0].payload.startswith("${")


async def test_ssti_no_fp_on_a_pure_echo() -> None:
    assert (
        await _ssti(lambda r: jresp({"source": _template(r), "rendered": _template(r)}))
        == []
    )


async def test_ssti_no_fp_when_a_number_matches_once_but_not_on_confirmation() -> None:
    state = {"hits": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        source = _template(request)
        rendered = _evaluate(source, "{{", "}}")
        if rendered != source and state["hits"] == 0:  # a one-off coincidence
            state["hits"] += 1
            return jresp({"rendered": "ok", "counter": rendered})
        return jresp({"rendered": "ok", "counter": "0"})

    assert await _ssti(handler) == []


async def test_ssti_no_fp_when_the_product_is_part_of_a_longer_number() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        rendered = _evaluate(_template(request), "{{", "}}")
        digits = re.sub(r"\D", "", rendered) or "0"
        return jresp({"order": f"9{digits}1", "price": f"1.{digits}", "rendered": "ok"})

    assert await _ssti(handler) == []


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ("result: 12345678.", True),
        ("12,345,678", True),
        ("12.345.678", True),
        ("12 345 678", True),
        ("12 345 678", True),
        ("a,12345678,b", True),
        ("912345678", False),
        ("123456789", False),
        ("1.12345678", False),
        ("12345678.5", False),
        ("12,345,6789", False),
    ],
)
def test_ssti_product_pattern_boundaries(text: str, found: bool) -> None:
    assert (_product_pattern(12345678).search(text) is not None) is found


def test_ssti_payloads_cover_jinja_first() -> None:
    assert ssti_payload(_SSTI_SYNTAXES[0], 7, 6) == "{{7*6}}"
    assert {s[0] for s in _SSTI_SYNTAXES} >= {"{{", "${", "#{", "<%= "}


@pytest.mark.parametrize("unit", ["1", "12,", "1.2", "12 3", "12345678"[:7]])
def test_ssti_product_search_is_fast_on_a_hostile_2mib_body(unit: str) -> None:
    body = unit * (2_097_152 // len(unit) + 1)
    pattern = _product_pattern(12345678)
    started = time.perf_counter()
    pattern.search(body)
    assert time.perf_counter() - started < 0.5
