"""The fuzz phase: value generation, request building and the 5xx / timeout oracle.

Every scan runs the real engine (discovery → baseline → fuzz) and the real
:class:`~chaos_kitten.http.HttpExecutor` against an in-process fake API behind
``httpx.MockTransport`` — no sockets.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from chaos_kitten.engine.phases import (
    BaselinePhase,
    DiscoveryPhase,
    load_optional_phase,
)
from chaos_kitten.engine.phases.fuzz import (
    BODY_POINT,
    SKIP_MUTATION,
    SKIP_UPDATE_NO_CREATE,
    FuzzLimits,
    FuzzPhase,
    FuzzValue,
    body_probes,
    build_request,
    dump_json,
    fuzz_fields,
    fuzz_values,
    is_unhandled_error,
    json_with,
    leaked_signatures,
)
from chaos_kitten.engine.scanner import ScanEngine
from chaos_kitten.engine.store import RunStore
from chaos_kitten.ingest import parse_graphql_sdl, parse_openapi
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.http import (
    ErrorKind,
    Exchange,
    FormBody,
    GraphQLBody,
    JsonBody,
    RawBody,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter
from chaos_kitten.profiles import load_profiles
from tests.engine._support import factory_for, json_response, make_config

TRACE = (
    "Traceback (most recent call last):\n"
    '  File "/srv/app/orders.py", line 42, in create_order\n'
    "TypeError: '<' not supported between instances of 'str' and 'int'"
)

SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Fuzz Target", "version": "1.0.0"},
    "paths": {
        "/orders": {
            "post": {
                "summary": "Create an order",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["quantity", "item"],
                                "properties": {
                                    "quantity": {
                                        "type": "integer",
                                        "minimum": 1,
                                        "maximum": 100,
                                    },
                                    "item": {"type": "string", "maxLength": 20},
                                    "note": {"type": "string"},
                                },
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "created"}},
            }
        },
        "/items": {
            "get": {
                "summary": "List items",
                "parameters": [
                    {"name": "limit", "in": "query", "schema": {"type": "integer"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/items/{item_id}": {
            "delete": {
                "summary": "Delete an item",
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "integer"},
                    }
                ],
                "responses": {"204": {"description": "deleted"}},
            }
        },
    },
}

Handler = Callable[[httpx.Request], Awaitable[httpx.Response]]


class FakeApi:
    """Fake target. ``mode`` per endpoint picks a behaviour for malformed input.

    * ``orders``: ``validate`` (400 on bad input), ``trace`` (500 + Python
      traceback when ``quantity`` is not an int), ``crash_once`` (500 for the
      first malformed request only), ``break`` (500 for everything after the
      first malformed request), ``down`` (connection refused afterwards).
    * ``items``: ``validate`` or ``plain`` (bare 500 when ``limit`` is not
      digits), ``slow`` (sleeps when ``limit`` contains ``e``), ``slow_once``.
    """

    def __init__(
        self, orders: str = "validate", items: str = "validate", *, delay: float = 1.0
    ) -> None:
        self.orders = orders
        self.items = items
        self.delay = delay
        self.requests: list[httpx.Request] = []
        self.malformed = 0
        self.broken = False
        self.slow_hits = 0

    def bodies(self, path: str) -> list[bytes]:
        return [r.content for r in self.requests if r.url.path == path]

    def methods(self, path_prefix: str) -> list[tuple[str, str]]:
        return [
            (r.method, r.url.path)
            for r in self.requests
            if r.url.path.startswith(path_prefix)
        ]

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.broken:
            if self.orders == "down":
                raise httpx.ConnectError("connection refused", request=request)
            return httpx.Response(500, text="Internal Server Error")
        path = request.url.path
        if path == "/orders" and request.method == "POST":
            return self._orders(request)
        if path == "/items" and request.method == "GET":
            return await self._items(request)
        if path.startswith("/items/") and request.method == "DELETE":
            return httpx.Response(204)
        return json_response({"error": "not found"}, 404)

    def _orders(self, request: httpx.Request) -> httpx.Response:
        try:
            body = json.loads(request.content)
        except ValueError:
            return json_response({"error": "invalid JSON"}, 400)
        quantity = body.get("quantity") if isinstance(body, dict) else None
        valid = (
            isinstance(body, dict) and type(quantity) is int and 1 <= quantity <= 100
        )
        if valid:
            return json_response({"id": 7, "status": "created"}, 201)
        self.malformed += 1
        if (
            self.orders == "trace"
            and isinstance(body, dict)
            and type(quantity) is not int
        ):
            return httpx.Response(
                500, text=TRACE, headers={"content-type": "text/plain"}
            )
        if self.orders == "crash_once" and self.malformed == 1:
            return httpx.Response(500, text="Internal Server Error")
        if self.orders in ("break", "down"):
            self.broken = True
            return httpx.Response(500, text="Internal Server Error")
        return json_response({"error": "validation failed"}, 400)

    async def _items(self, request: httpx.Request) -> httpx.Response:
        limit = request.url.params.get("limit", "10")
        if limit.isdigit():
            return json_response({"items": [{"id": 1}], "limit": int(limit)})
        if self.items == "plain":
            return httpx.Response(500, text="Internal Server Error")
        if self.items in ("slow", "slow_once") and "e" in limit.lower():
            self.slow_hits += 1
            if self.items == "slow" or self.slow_hits == 1:
                await asyncio.sleep(self.delay)
        return json_response({"error": "limit must be a number"}, 400)


def _surface(spec: dict[str, Any] | None = None) -> ApiSurface:
    return parse_openapi(spec or SPEC)


async def _scan(
    api: Handler,
    *,
    level: int = 2,
    surface: ApiSurface | None = None,
    store: RunStore | None = None,
    interceptor: Callable[[RequestSpec], Awaitable[RequestSpec | None]] | None = None,
    with_profile: bool = True,
    **over: Any,
) -> ScanResult:
    scan = {"fuzz": True, "fuzz_level": level, **over.pop("scan", {})}
    config = make_config(scan=scan, **over)
    engine = ScanEngine(
        config,
        executor_factory=factory_for(api),
        surface=surface or _surface(),
        profiles=load_profiles(include=["fuzz"]) if with_profile else [],
        phases=[DiscoveryPhase(), BaselinePhase(), FuzzPhase()],
        interceptor=interceptor,
        store=store,
        persist=store is not None,
    )
    return await engine.run()


def _fuzz_findings(result: ScanResult) -> list[Any]:
    return [f for f in result.findings if f.rule_id.startswith("fuzz.")]


def _notes(result: ScanResult, key: str) -> list[str]:
    return next(c.notes for c in result.coverage if c.key == key)


# ------------------------------------------------------------------ registry


def test_fuzz_phase_is_registered_and_gated_by_config() -> None:
    phase = load_optional_phase("fuzz")
    assert isinstance(phase, FuzzPhase)
    assert phase.enabled(make_config(scan={"fuzz": True}))
    assert not phase.enabled(make_config())


# ------------------------------------------------------------------ true positives


async def test_reproducible_500_with_stack_trace_is_a_medium_finding() -> None:
    api = FakeApi(orders="trace")
    result = await _scan(api)
    findings = [f for f in _fuzz_findings(result) if f.path == "/orders"]
    assert len(findings) == 1, findings
    finding = findings[0]
    assert finding.rule_id == "fuzz.unhandled-error"
    assert finding.severity == Severity.MEDIUM
    assert finding.confidence == Confidence.FIRM
    assert finding.method == "POST"
    assert finding.location == ParamLocation.BODY
    assert finding.parameter == "quantity"
    assert finding.profile_id == "fuzz"
    assert "CWE-209" in finding.cwe and "CWE-20" in finding.cwe
    assert any("Python" in m for m in finding.evidence.matched)
    assert len(finding.evidence.exchanges) == 2  # the input and its reproduction
    assert all(e.status == 500 for e in finding.evidence.exchanges)
    assert (
        finding.evidence.baseline is not None
        and finding.evidence.baseline.status == 201
    )
    assert finding.payload and finding.payload.isascii()
    assert result.status == ScanStatus.COMPLETED


async def test_plain_500_is_low_and_reported_once_per_field() -> None:
    api = FakeApi(items="plain")
    result = await _scan(api, level=5)
    findings = [f for f in _fuzz_findings(result) if f.path == "/items"]
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == Severity.LOW
    assert finding.location == ParamLocation.QUERY and finding.parameter == "limit"
    assert "CWE-209" not in finding.cwe
    # The field is left alone once the finding is confirmed: input, repro, control.
    limit_requests = [
        r
        for r in api.requests
        if r.url.path == "/items" and r.url.params.get("limit", "").isdigit() is False
    ]
    assert len(limit_requests) <= 3


async def test_finding_survives_persistence(tmp_path: Path) -> None:
    store = RunStore(tmp_path)
    api = FakeApi(orders="trace")
    result = await _scan(api, level=5, store=store)
    assert _fuzz_findings(result)
    loaded = store.load_result(result.id)
    assert [f.id for f in _fuzz_findings(loaded)] == [
        f.id for f in _fuzz_findings(result)
    ]


async def test_scan_without_the_fuzz_profile_uses_defaults() -> None:
    result = await _scan(FakeApi(orders="trace"), with_profile=False)
    finding = next(f for f in _fuzz_findings(result) if f.path == "/orders")
    assert finding.profile_id is None
    assert finding.remediation and finding.cwe and finding.owasp


# ------------------------------------------------------------------ false positives


async def test_api_that_validates_input_has_no_fuzz_findings() -> None:
    api = FakeApi()
    result = await _scan(api, level=3)
    assert _fuzz_findings(result) == []
    assert api.malformed > 5  # inputs really reached the server
    assert any(n.startswith("fuzz (level 3)") for n in _notes(result, "POST /orders"))
    assert any("no unhandled error" in n for n in _notes(result, "GET /items"))


async def test_non_reproducible_server_error_is_ignored() -> None:
    api = FakeApi(orders="crash_once")
    result = await _scan(api)
    assert _fuzz_findings(result) == []
    assert api.malformed >= 2  # the crash was retried and did not happen again


async def test_endpoint_whose_baseline_fails_is_not_fuzzed() -> None:
    async def api(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="always broken")

    result = await _scan(api)
    assert _fuzz_findings(result) == []
    assert any(
        "already fails with HTTP 500" in n for n in _notes(result, "POST /orders")
    )


async def test_server_that_breaks_for_everyone_is_not_blamed_on_the_input() -> None:
    api = FakeApi(orders="break")
    result = await _scan(api)
    assert [f for f in _fuzz_findings(result) if f.path == "/orders"] == []
    assert any("stopped" in n for n in _notes(result, "POST /orders"))


async def test_target_going_down_halts_the_phase_without_findings() -> None:
    api = FakeApi(orders="down")
    result = await _scan(api, level=3)
    assert _fuzz_findings(result) == []
    assert any("stopped responding" in w for w in result.warnings)
    assert result.status == ScanStatus.INCOMPLETE
    assert (
        len(api.requests) < 10
    )  # the phase stopped instead of hammering a dead target


async def test_one_benign_probe_decides_for_all_lanes_when_the_target_dies() -> None:
    """Concurrent lanes that lose their connection share one "is it down?" probe."""
    api = FakeApi(orders="down")
    result = await _scan(
        api, level=3, executor={"max_concurrency": 8, "per_host_concurrency": 8}
    )
    probes = [w for w in result.warnings if w.startswith("fuzz: the target stopped")]
    assert len(probes) == 1, probes
    assert result.status == ScanStatus.INCOMPLETE


async def test_dropped_connection_on_one_input_is_noted_not_reported() -> None:
    async def api(request: httpx.Request) -> httpx.Response:
        if (
            request.url.path == "/items"
            and not request.url.params.get("limit", "1").isdigit()
        ):
            raise httpx.RemoteProtocolError(
                "server closed the connection", request=request
            )
        return json_response({"ok": True})

    result = await _scan(api, level=2, scan={"fuzz": True})
    assert _fuzz_findings(result) == []
    assert result.warnings == []
    assert any("no HTTP answer (protocol)" in n for n in _notes(result, "GET /items"))


async def test_reproducible_timeout_is_only_an_info_finding() -> None:
    api = FakeApi(items="slow", delay=1.0)
    result = await _scan(
        api,
        level=3,
        executor={"timeout": {"connect": 0.2, "read": 0.3, "total": 0.3}},
    )
    findings = _fuzz_findings(result)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "fuzz.slow-response"
    assert finding.severity == Severity.INFO
    assert finding.confidence == Confidence.TENTATIVE
    assert len(finding.evidence.exchanges) == 3
    assert finding.evidence.exchanges[0].error_kind == ErrorKind.TIMEOUT


async def test_one_off_timeout_is_not_reported() -> None:
    api = FakeApi(items="slow_once", delay=1.0)
    result = await _scan(
        api,
        level=3,
        executor={"timeout": {"connect": 0.2, "read": 0.3, "total": 0.3}},
    )
    assert _fuzz_findings(result) == []


async def test_client_side_refusals_are_never_reported() -> None:
    async def veto(spec: RequestSpec) -> RequestSpec | None:
        return None if spec.tags.get("phase") == "fuzz" else spec

    api = FakeApi(orders="trace", items="plain")
    result = await _scan(api, interceptor=veto, scan={"interactive": True})
    assert _fuzz_findings(result) == []
    assert api.malformed == 0  # nothing malformed ever reached the target


# ------------------------------------------------------------------ safety and budget


async def test_delete_endpoints_are_not_fuzzed_without_destructive_mode() -> None:
    api = FakeApi()
    await _scan(api)
    assert [m for m in api.methods("/items/") if m[0] == "DELETE"] == []


async def test_delete_path_ids_are_never_mutated_in_destructive_mode() -> None:
    api = FakeApi()
    await _scan(api, level=5, safety={"destructive_mode": True})
    deletes = [p for m, p in api.methods("/items/") if m == "DELETE"]
    assert deletes  # the endpoint is in scope ...
    assert len(set(deletes)) == 1  # ... but its id is never fuzzed


# ------------------------------------------- safe mode: never overwrite others' data


def _profiles_spec(*, with_create: bool) -> dict[str, Any]:
    item_id = {
        "name": "id",
        "in": "path",
        "required": True,
        "schema": {"type": "integer", "example": 1},
    }
    body = {
        "required": True,
        "content": {
            "application/json": {
                "schema": {
                    "type": "object",
                    "properties": {"display_name": {"type": "string"}},
                }
            }
        },
    }
    paths: dict[str, Any] = {
        "/profiles/{id}": {
            "get": {
                "parameters": [item_id],
                "responses": {"200": {"description": "ok"}},
            },
            "patch": {
                "parameters": [item_id],
                "requestBody": body,
                "responses": {"200": {"description": "ok"}},
            },
        }
    }
    if with_create:
        paths["/profiles"] = {
            "post": {"requestBody": body, "responses": {"201": {"description": "ok"}}}
        }
    return {"openapi": "3.0.3", "info": {"title": "P", "version": "1"}, "paths": paths}


class ProfilesApi:
    """Profile 1 is a real customer's; every accepted PATCH is persisted."""

    def __init__(self) -> None:
        self.db: dict[int, dict[str, Any]] = {
            1: {"id": 1, "display_name": "Alice (real customer)"}
        }
        self.patched: list[int] = []

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/profiles":
            new_id = max(self.db) + 1
            self.db[new_id] = {"id": new_id, "display_name": "scan"}
            return json_response(self.db[new_id], 201)
        tail = request.url.path.rsplit("/", 1)[-1]
        record = self.db.get(int(tail)) if tail.isdigit() else None
        if record is None:
            return json_response({"error": "not found"}, 404)
        if request.method == "PATCH":
            try:
                body = json.loads(request.content)
            except ValueError:
                return json_response({"error": "bad json"}, 400)
            value = body.get("display_name") if isinstance(body, dict) else None
            if isinstance(value, str):
                record["display_name"] = value
                self.patched.append(record["id"])
        return json_response(record)


async def test_safe_mode_never_fuzzes_an_update_of_an_existing_object() -> None:
    api = ProfilesApi()
    result = await _scan(
        api, level=3, surface=_surface(_profiles_spec(with_create=False))
    )
    assert api.patched == [1]  # only the baseline's one benign request
    assert len(api.db[1]["display_name"]) < 32  # no fuzz value was stored
    assert SKIP_UPDATE_NO_CREATE in _notes(result, "PATCH /profiles/{id}")


async def test_safe_mode_fuzzes_updates_on_a_resource_the_scan_created() -> None:
    api = ProfilesApi()
    result = await _scan(
        api, level=3, surface=_surface(_profiles_spec(with_create=True))
    )
    assert api.patched.count(1) == 1  # the baseline only
    own = {i for i in api.patched if i != 1}
    assert len(own) == 1  # one resource of its own, and its id is never fuzzed
    assert len(api.patched) > 5  # the update endpoint was fuzzed there
    assert any(
        "resource the scan created" in note
        for note in _notes(result, "PATCH /profiles/{id}")
    )


async def test_destructive_mode_fuzzes_updates_of_existing_objects() -> None:
    api = ProfilesApi()
    await _scan(
        api,
        level=3,
        surface=_surface(_profiles_spec(with_create=False)),
        safety={"destructive_mode": True},
    )
    assert api.patched.count(1) > 5


async def test_safe_mode_skips_graphql_mutations_that_change_existing_data() -> None:
    seen: list[str] = []

    async def graphql(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        query = str(body.get("query", "")) if isinstance(body, dict) else ""
        seen.append("updateNote" if "updateNote" in query else "createNote")
        return json_response({"data": {}})

    surface = parse_graphql_sdl(
        "type Note { id: ID! title: String }\n"
        "type Query { note(id: ID!): Note }\n"
        "type Mutation {\n"
        "  createNote(title: String): Note\n"
        "  updateNote(id: ID!, title: String): Note\n"
        "}\n"
    )
    result = await _scan(graphql, level=3, surface=surface)
    assert seen.count("updateNote") == 1  # the baseline's benign request only
    assert seen.count("createNote") > 1  # a create-only mutation is still fuzzed
    update = next(c for c in result.coverage if "updateNote" in c.key)
    assert SKIP_MUTATION in update.notes


async def test_budget_exhaustion_stops_fuzzing() -> None:
    api = FakeApi()
    result = await _scan(api, level=5, safety={"max_requests": 12})
    assert len(api.requests) <= 12
    assert result.status == ScanStatus.INCOMPLETE


async def test_level_controls_the_volume_and_the_size_of_inputs() -> None:
    low, high = FakeApi(), FakeApi()
    await _scan(low, level=1)
    await _scan(high, level=5)
    assert len(low.requests) < len(high.requests)
    assert max(len(b) for b in low.bodies("/orders")) < 1024
    assert max(len(b) for b in high.bodies("/orders")) > 32_000


async def test_json_bodies_are_serialized_raw_so_odd_values_reach_the_server() -> None:
    api = FakeApi()
    result = await _scan(api, level=5)
    bodies = [b.decode("utf-8", "replace") for b in api.bodies("/orders")]
    joined = "\n".join(bodies)
    assert '"quantity":NaN' in joined
    assert '"quantity":1e999' in joined
    assert "\\ud800ck" in joined
    assert "[[[[[[[[" in joined
    assert any(b == "[]" for b in bodies)  # whole-body probe
    assert result.stats.requests_failed == 0
    assert result.errors == []


# ------------------------------------------------------------------ unit: values


def test_schema_constraints_come_first_and_values_are_deterministic() -> None:
    limits = FuzzLimits.for_level(3)
    schema = {"type": "integer", "minimum": 1, "maximum": 100}
    first = fuzz_values(
        "integer",
        schema,
        location=ParamLocation.BODY,
        json_location=True,
        required=False,
        limits=limits,
    )
    again = fuzz_values(
        "integer",
        schema,
        location=ParamLocation.BODY,
        json_location=True,
        required=False,
        limits=limits,
    )
    assert first == again
    assert [v.json for v in first[:2]] == ["0", "101"]
    assert len(first) == limits.values


def test_values_respect_the_location() -> None:
    limits = FuzzLimits.for_level(5)
    path = fuzz_values(
        "string",
        {},
        location=ParamLocation.PATH,
        json_location=False,
        required=True,
        limits=limits,
    )
    assert path and all(v.text is not None for v in path)
    assert all(v.text and "/" not in v.text and v.text.strip() for v in path)
    assert not any(v.remove for v in path)
    query = fuzz_values(
        "integer",
        {},
        location=ParamLocation.QUERY,
        json_location=False,
        required=True,
        limits=limits,
    )
    assert {v.shape for v in query if v.shape} == {"array", "object", "repeat"}
    assert any(v.remove for v in query)
    body = fuzz_values(
        "string",
        {"format": "email", "enum": ["a"]},
        location=ParamLocation.BODY,
        json_location=True,
        required=False,
        limits=limits,
    )
    labels = [v.label for v in body]
    assert (
        labels[0] == "value outside the enum" and "malformed e-mail address" in labels
    )
    assert all(v.json is not None for v in body)


def test_limits_are_clamped() -> None:
    assert FuzzLimits.for_level(0) == FuzzLimits.for_level(1)
    assert FuzzLimits.for_level(9) == FuzzLimits.for_level(5)
    assert FuzzLimits.for_level(1).string < FuzzLimits.for_level(5).string


def test_string_values_have_no_lone_surrogates_outside_json_escapes() -> None:
    for level in range(1, 6):
        for typ in ("string", "integer", "number", "boolean", "array", "object"):
            for value in fuzz_values(
                typ,
                {},
                location=ParamLocation.QUERY,
                json_location=False,
                required=True,
                limits=FuzzLimits.for_level(level),
            ):
                if value.text is not None:
                    value.text.encode("utf-8")  # storable in reports
            for value in fuzz_values(
                typ,
                {},
                location=ParamLocation.BODY,
                json_location=True,
                required=True,
                limits=FuzzLimits.for_level(level),
            ):
                if value.json is not None:
                    value.json.encode("utf-8")


def test_dump_json_keeps_odd_values_encodable() -> None:
    assert dump_json({"a": float("nan")}) == '{"a":NaN}'
    text = dump_json({"s": "\ud800"})
    text.encode("utf-8")
    assert "\\ud800" in text
    assert dump_json({"e": "é"}) == '{"e":"é"}'


# ------------------------------------------------------------------ unit: requests


def _spec(**kw: Any) -> RequestSpec:
    return RequestSpec(method="POST", path="/x", tags={"endpoint": "POST /x"}, **kw)


def test_json_with_sets_and_removes_fields_without_touching_the_original() -> None:
    body = JsonBody(value={"user": {"age": 3, "name": "a"}})
    value = FuzzValue("NaN", "boundary", json="NaN")
    assert json_with(body, "/user/age", value) == '{"user":{"age":NaN,"name":"a"}}'
    removed = json_with(
        body, "/user/name", FuzzValue("missing", "missing", remove=True)
    )
    assert removed == '{"user":{"age":3}}'
    assert body.value == {"user": {"age": 3, "name": "a"}}
    assert (
        json_with(body, "/nope/deeper", FuzzValue("missing", "missing", remove=True))
        is None
    )


def test_build_request_serializes_graphql_variables() -> None:
    base = _spec(
        body=GraphQLBody(
            query="query Q($id: Int) { item(id: $id) { id } }",
            variables={"id": 1},
            operation_name="Q",
        )
    )
    point = InjectionPoint(location=ParamLocation.BODY, name="/id", json_type="integer")
    spec = build_request(base, point, FuzzValue("1e999", "boundary", json="1e999"))
    assert spec is not None and isinstance(spec.body, RawBody)
    doc = spec.body.content
    assert '"variables":{"id":1e999}' in doc and '"operationName":"Q"' in doc
    assert spec.retry is False and spec.tags["phase"] == "fuzz"


def test_build_request_for_text_locations() -> None:
    base = RequestSpec(
        method="GET",
        path="/items/{id}",
        path_params={"id": "1"},
        query=[("limit", "5"), ("q", "x")],
        tags={"endpoint": "GET /items/{id}"},
    )
    limit = InjectionPoint(
        location=ParamLocation.QUERY, name="limit", json_type="integer"
    )
    shaped = build_request(base, limit, FuzzValue("array", "structure", shape="array"))
    assert (
        shaped is not None
        and ("limit[]", "5") in shaped.query
        and ("limit", "5") not in shaped.query
    )
    repeat = build_request(
        base, limit, FuzzValue("repeat", "structure", shape="repeat")
    )
    assert repeat is not None and [k for k, _ in repeat.query].count("limit") == 2
    dropped = build_request(base, limit, FuzzValue("missing", "missing", remove=True))
    assert dropped is not None and all(k != "limit" for k, _ in dropped.query)
    path = InjectionPoint(location=ParamLocation.PATH, name="id", json_type="integer")
    mutated = build_request(
        base, path, FuzzValue("NaN", "boundary", json="NaN", text="NaN")
    )
    assert mutated is not None and mutated.path_params == {"id": "NaN"}
    assert (
        build_request(base, path, FuzzValue("null", "null", json="null")) is None
    )  # JSON-only


def test_form_fields_and_body_probes() -> None:
    base = _spec(body=FormBody(fields=[("name", "kit"), ("age", "3")]))
    point = InjectionPoint(location=ParamLocation.BODY, name="age", json_type="integer")
    spec = build_request(base, point, FuzzValue("missing", "missing", remove=True))
    assert (
        spec is not None
        and isinstance(spec.body, FormBody)
        and spec.body.fields == [("name", "kit")]
    )
    probes = body_probes(base, FuzzLimits.for_level(5))
    assert probes and all(p.body is not None for p in probes)
    json_base = _spec(
        body=JsonBody(value={"a": 1}),
        headers={"Content-Type": "application/vnd.ck+json"},
    )
    json_probes = body_probes(json_base, FuzzLimits.for_level(5))
    assert len(json_probes) == FuzzLimits.for_level(5).body_probes
    plain = build_request(json_base, BODY_POINT, json_probes[1])
    assert plain is not None and isinstance(plain.body, RawBody)
    assert (
        plain.body.content_type == "text/plain" and "Content-Type" not in plain.headers
    )
    assert (
        len(body_probes(json_base, FuzzLimits.for_level(1)))
        == FuzzLimits.for_level(1).body_probes
    )


def test_fuzz_fields_skip_headers_files_and_delete_ids() -> None:
    endpoint = Endpoint(
        method="DELETE",
        path="/items/{id}",
        parameters=[
            Parameter(
                name="id",
                location=ParamLocation.PATH,
                required=True,
                schema={"type": "integer"},
            ),
            Parameter(
                name="X-Trace",
                location=ParamLocation.HEADER,
                required=True,
                schema={"type": "string"},
            ),
            Parameter(
                name="force", location=ParamLocation.QUERY, schema={"type": "boolean"}
            ),
        ],
    )
    base = RequestSpec(
        method="DELETE",
        path="/items/{id}",
        path_params={"id": "1"},
        query=[("force", "true")],
        headers={"X-Trace": "t"},
    )
    names = [
        (f.point.location, f.point.name) for f in fuzz_fields(endpoint, base, limit=10)
    ]
    assert names == [(ParamLocation.QUERY, "force")]


# ------------------------------------------------------------------ unit: oracle


def _exchange(
    status: int | None, kind: ErrorKind = ErrorKind.NONE, body: str = ""
) -> Exchange:
    response = ResponseRecord(status=status, body=body) if status is not None else None
    return Exchange(spec=_spec(), response=response, error_kind=kind)


@pytest.mark.parametrize(
    ("status", "kind", "expected"),
    [
        (500, ErrorKind.NONE, True),
        (502, ErrorKind.NONE, True),
        (501, ErrorKind.NONE, False),
        (503, ErrorKind.NONE, False),
        (400, ErrorKind.NONE, False),
        (None, ErrorKind.TIMEOUT, False),
        (None, ErrorKind.INVALID_REQUEST, False),
        (None, ErrorKind.PROTOCOL, False),
    ],
)
def test_only_real_unhandled_5xx_answers_count(
    status: int | None, kind: ErrorKind, expected: bool
) -> None:
    assert is_unhandled_error(_exchange(status, kind)) is expected


def test_signatures_present_in_the_baseline_do_not_count() -> None:
    attack = _exchange(500, body=TRACE)
    assert leaked_signatures([attack], [_exchange(200, body="ok")])
    assert leaked_signatures([attack], [_exchange(200, body=TRACE)]) == []
