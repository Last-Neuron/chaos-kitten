"""The two-user test finds an object to test with, or says that it could not.

An API description seldom has an example id that belongs to the first user. The
check used to try ``1``, get a 404 and report nothing, which read as a pass
(issue #305). It now takes ids from what the API lists, and an endpoint without
an answer is reported as untested.
"""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
from conftest import (
    FakeTarget,
    json_response,
    make_config,
    make_endpoint,
    profile,
    run_active,
)

from chaos_kitten.detection.active.access_control import (
    BOLA_NO_USER,
    BOLA_ONE_USER,
    BOLA_SAFE_MODE,
    BolaCheck,
)
from chaos_kitten.detection.active.own_objects import (
    MAX_OBJECTS,
    listed_items,
    object_id,
)
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.scan import UntestedCheck
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter

TOKENS = {"asha-token": "asha", "ben-token": "ben"}
AUTH = {
    "identities": {
        "default": {"type": "bearer", "token": "asha-token"},
        "user_b": {"type": "bearer", "token": "ben-token"},
    }
}
ORDERS = [
    {"id": 1041, "owner": "asha", "address": "12 Park Street, Kolkata"},
    {"id": 1042, "owner": "ben", "address": "4 Lake Road, Mumbai"},
]
CATALOGUE = [
    {"id": 7, "name": "Blue mug", "price": 12},
    {"id": 8, "name": "Red mug", "price": 14},
]


class Api:
    """A small orders API. ``broken`` leaves the ownership check out."""

    def __init__(
        self,
        *,
        broken: bool = False,
        rows: list[dict[str, Any]] | None = None,
        resource: str = "orders",
        everyone_lists_all: bool = False,
        anonymous: bool = False,
        hide_owner: bool = False,
        me: bool = True,
        tokens: dict[str, str] | None = None,
        wrap: str | None = None,
    ) -> None:
        self.broken = broken
        self.rows = ORDERS if rows is None else rows
        self.resource = resource
        self.everyone_lists_all = everyone_lists_all
        self.anonymous = anonymous
        self.hide_owner = hide_owner
        self.me = me
        self.tokens = TOKENS if tokens is None else tokens
        self.wrap = wrap
        self.requests: list[tuple[str, str, str | None]] = []

    def show(self, row: dict[str, Any]) -> dict[str, Any]:
        if self.hide_owner:
            return {k: v for k, v in row.items() if k != "owner"}
        return row

    def __call__(self, request: httpx.Request) -> httpx.Response:
        token = request.headers.get("authorization", "").removeprefix("Bearer ")
        who = self.tokens.get(token)
        path = request.url.path
        self.requests.append((request.method, path, who))
        if who is None and not self.anonymous:
            return json_response({"detail": "Unknown token"}, status=401)
        if path == "/me" and self.me:
            return json_response({"username": who})
        if path == f"/{self.resource}":
            rows = [
                self.show(r)
                for r in self.rows
                if self.everyone_lists_all or r.get("owner") == who
            ]
            return json_response(
                {self.wrap: rows, "total": len(rows)} if self.wrap else rows
            )
        head, _, last = path.rpartition("/")
        if head == f"/{self.resource}":
            row = next((r for r in self.rows if str(r["id"]) == last), None)
            if row is not None and (self.broken or row.get("owner", who) == who):
                return json_response(self.show(row))
        return json_response({"detail": "Not found"}, status=404)


def item(path: str, *names: str, method: str = "GET", **kwargs: Any) -> Endpoint:
    return make_endpoint(
        method,
        path,
        requires_auth=kwargs.pop("requires_auth", True),
        parameters=[
            Parameter(name=n, location=ParamLocation.PATH, required=True) for n in names
        ],
        **kwargs,
    )


ORDER = item("/orders/{order_id}", "order_id")
LIST = make_endpoint("GET", "/orders", requires_auth=True)
ME = make_endpoint("GET", "/me", requires_auth=True)


async def check(
    api: Any,
    *surface: Endpoint,
    endpoint: Endpoint = ORDER,
    values: dict[str, str] | None = None,
    config: dict[str, Any] | None = None,
    identities: tuple[str, ...] = ("default", "user_b"),
    notes: list[str] | None = None,
) -> tuple[list[Finding], list[UntestedCheck]]:
    base = RequestSpec(method=endpoint.method, path=endpoint.path)
    names = [p.name for p in endpoint.params_in(ParamLocation.PATH)]
    base.path_params = values or dict.fromkeys(names, "1")
    untested: list[UntestedCheck] = []
    settings: dict[str, Any] = {"auth": AUTH, **(config or {})}
    findings = await run_active(
        BolaCheck(),
        target=FakeTarget(handler=api, config=make_config(**settings)),
        endpoint=endpoint,
        base_request=base,
        point=None,
        profile=profile("bola"),
        surface=ApiSurface(endpoints=[endpoint, *surface]),
        identities=identities,
        notes=notes,
        untested=untested,
    )
    return findings, untested


# ------------------------------------------------------------ the orders API


class TestOrdersApi:
    @pytest.mark.parametrize("wrap", [None, "orders", "items"])
    async def test_planted_bug_is_found_without_an_example_id(
        self, wrap: str | None
    ) -> None:
        api = Api(broken=True, wrap=wrap)
        findings, untested = await check(api, LIST, ME)
        assert [(f.severity, f.confidence) for f in findings] == [
            (Severity.HIGH, Confidence.FIRM)
        ]
        assert "GET /orders lists it" in findings[0].description
        assert untested == []
        # Only the first user's order was read as the other user.
        assert ("GET", "/orders/1041", "ben") in api.requests
        assert not [r for r in api.requests if r[1] == "/orders/1042"]
        assert {method for method, _, _ in api.requests} == {"GET"}

    async def test_safe_twin_is_clean_and_counts_as_tested(self) -> None:
        api = Api(broken=False)
        assert await check(api, LIST, ME) == ([], [])
        assert ("GET", "/orders/1041", "ben") in api.requests

    async def test_owner_field_proves_it_without_a_who_am_i_endpoint(self) -> None:
        findings, untested = await check(Api(broken=True, me=False), LIST)
        assert [f.confidence for f in findings] == [Confidence.FIRM]
        assert "'owner' field" in findings[0].evidence.matched[1]
        assert untested == []

    async def test_without_proof_of_ownership_it_is_unclear(self) -> None:
        api = Api(broken=True, me=False, hide_owner=True)
        findings, untested = await check(api, LIST)
        assert [(f.severity, f.confidence) for f in findings] == [
            (Severity.MEDIUM, Confidence.TENTATIVE)
        ]
        assert [(u.outcome, u.blocking) for u in untested] == [("unclear", True)]
        assert "auth.shared" in untested[0].reason


# --------------------------------------------------------- public and shared


class TestNoFalseAlarms:
    async def test_public_objects(self) -> None:
        api = Api(
            rows=CATALOGUE, resource="products", everyone_lists_all=True, anonymous=True
        )
        product = item("/products/{product_id}", "product_id")
        listing = make_endpoint("GET", "/products", requires_auth=True)
        assert await check(api, listing, ME, endpoint=product) == ([], [])

    async def test_objects_the_api_lists_to_both_users(self) -> None:
        api = Api(rows=CATALOGUE, resource="products", everyone_lists_all=True)
        product = item("/products/{product_id}", "product_id")
        listing = make_endpoint("GET", "/products", requires_auth=True)
        notes: list[str] = []
        found = await check(api, listing, ME, endpoint=product, notes=notes)
        assert found == ([], [])
        assert any("shared" in note for note in notes)

    async def test_owned_objects_listed_to_both_are_not_an_alarm(self) -> None:
        """A feed of posts, or a list that shows too much: only a person knows."""
        api = Api(broken=True, everyone_lists_all=True)
        findings, untested = await check(api, LIST, ME)
        assert findings == []
        assert [u.outcome for u in untested] == ["unclear"]
        assert "the list shows too much" in untested[0].reason

    async def test_auth_shared_leaves_the_operation_out(self) -> None:
        api = Api(broken=True)
        auth = {**AUTH, "shared": ["GET /orders/*"]}
        found = await check(api, LIST, ME, config={"auth": auth})
        assert found == ([], [])
        assert "ben" not in {who for _, _, who in api.requests}


# ----------------------------------------------------- no answer is no pass


class TestNoAnswer:
    async def test_no_list_operation(self) -> None:
        findings, untested = await check(Api(broken=True), ME)
        assert findings == []
        assert [(u.check, u.outcome, u.blocking) for u in untested] == [
            ("bola", "not_tested", True)
        ]
        assert "no GET operation of the API lists its orders" in untested[0].reason

    async def test_empty_list(self) -> None:
        findings, untested = await check(Api(broken=True, rows=[]), LIST, ME)
        assert findings == []
        assert "GET /orders listed nothing for 'default'" in untested[0].reason

    async def test_list_outside_the_scan_is_not_read(self) -> None:
        api = Api(broken=True)
        scan = {"scan": {"exclude_endpoints": ["GET /orders"]}}
        findings, untested = await check(api, LIST, ME, config=scan)
        assert findings == []
        assert "GET /orders is not part of this scan" in untested[0].reason
        assert not [r for r in api.requests if r[1] == "/orders"]

    async def test_expired_credentials_of_the_second_user(self) -> None:
        """They are refused everywhere, which is not proof of an ownership check."""
        api = Api(broken=True, tokens={"asha-token": "asha"})
        findings, untested = await check(api, LIST, ME, values={"order_id": "1041"})
        assert findings == []
        assert "refused the credentials of 'user_b'" in untested[0].reason

    @pytest.mark.parametrize("status", [401, 403])
    async def test_a_refusal_counts_when_the_credentials_work(
        self, status: int
    ) -> None:
        inner = Api()

        def api(request: httpx.Request) -> httpx.Response:
            answer = inner(request)
            if answer.status_code == 404 and request.url.path == "/orders/1041":
                return json_response({"detail": "no"}, status=status)
            return answer

        endpoints = (LIST, ME)
        # The scan has the baselines of the other operations: seed them.
        findings, untested = await check(api, *endpoints)
        assert findings == []
        # Without a baseline to repeat, a 401 alone proves nothing.
        assert [u.outcome for u in untested] == (["unclear"] if status == 401 else [])

    async def test_server_errors_for_the_second_user(self) -> None:
        inner = Api(broken=True)

        def api(request: httpx.Request) -> httpx.Response:
            answer = inner(request)
            if request.url.path == "/orders/1041" and inner.requests[-1][2] == "ben":
                return json_response({"detail": "boom"}, status=500)
            return answer

        findings, untested = await check(api, LIST, ME)
        assert findings == []
        assert "HTTP 500" in untested[0].reason

    async def test_same_credentials_twice(self) -> None:
        same = {"default": AUTH["identities"]["default"]}
        same["user_b"] = same["default"]
        found = await check(
            Api(broken=True), LIST, ME, config={"auth": {"identities": same}}
        )
        assert found[0] == []
        assert "same credentials" in found[1][0].reason

    async def test_writes_in_safe_mode_do_not_block(self) -> None:
        api = Api(broken=True)
        put = item("/orders/{order_id}", "order_id", method="PUT")
        findings, untested = await check(api, LIST, ME, endpoint=put)
        assert findings == []
        assert [(u.reason, u.blocking) for u in untested] == [(BOLA_SAFE_MODE, False)]
        assert "ben" not in {who for _, _, who in api.requests}

    async def test_destructive_mode_never_writes_to_an_object_it_found(self) -> None:
        api = Api(broken=True)
        put = item("/orders/{order_id}", "order_id", method="PUT")
        safety = {"safety": {"destructive_mode": True}}
        findings, untested = await check(api, LIST, ME, endpoint=put, config=safety)
        assert findings == []
        assert [u.blocking for u in untested] == [False]
        assert {path for m, path, _ in api.requests if m == "PUT"} == {"/orders/1"}

    async def test_one_user(self) -> None:
        _, untested = await check(Api(), LIST, ME, identities=("default",))
        assert [(u.reason, u.blocking) for u in untested] == [(BOLA_ONE_USER, False)]

    async def test_no_user(self) -> None:
        _, untested = await check(Api(), LIST, ME, identities=())
        assert [(u.reason, u.blocking) for u in untested] == [(BOLA_NO_USER, False)]

    async def test_operation_declared_public_does_not_block(self) -> None:
        public = item("/orders/{order_id}", "order_id", requires_auth=False)
        _, untested = await check(Api(rows=[]), LIST, ME, endpoint=public)
        assert [u.blocking for u in untested] == [False]


# ------------------------------------------------------------- finding ids


class TestFindingIds:
    async def test_object_below_an_own_object(self) -> None:
        """``/orders/{id}/lines/{line}``: the parent shows whose it is."""
        inner = Api(broken=True)

        def api(request: httpx.Request) -> httpx.Response:
            if (
                request.url.path == "/orders/1041/lines"
                and inner(request).status_code != 401
            ):
                return json_response([{"line_id": "a1", "sku": "mug"}])
            if request.url.path == "/orders/1041/lines/a1":
                if inner(request).status_code == 401:
                    return json_response({"detail": "no"}, status=401)
                return json_response({"line_id": "a1", "sku": "mug", "count": 2})
            return inner(request)

        line = item("/orders/{order_id}/lines/{line_id}", "order_id", "line_id")
        lines = item("/orders/{order_id}/lines", "order_id")
        findings, untested = await check(api, lines, LIST, ME, endpoint=line)
        assert [f.confidence for f in findings] == [Confidence.FIRM]
        assert untested == []

    @pytest.mark.parametrize("directory", [False, True])
    async def test_own_user_record(self, directory: bool) -> None:
        """A record is the user's own, unless the API has a directory of users."""
        users = {
            "asha": {"id": 31, "username": "asha", "email": "asha@example.test"},
            "ben": {"id": 32, "username": "ben", "email": "ben@example.test"},
        }

        def api(request: httpx.Request) -> httpx.Response:
            token = request.headers.get("authorization", "").removeprefix("Bearer ")
            who = TOKENS.get(token)
            if who is None:
                return json_response({"detail": "no"}, status=401)
            if request.url.path == "/me":
                return json_response(users[who])
            if request.url.path == "/users" and directory:
                return json_response(list(users.values()))
            for user in users.values():
                if request.url.path == f"/users/{user['id']}":
                    return json_response(user)
            return json_response({"detail": "no"}, status=404)

        user = item("/users/{user_id}", "user_id")
        listing = make_endpoint("GET", "/users", requires_auth=True)
        surface = (ME, listing) if directory else (ME,)
        findings, untested = await check(api, *surface, endpoint=user)
        if directory:
            assert findings == []
            assert [u.outcome for u in untested] == ["unclear"]
        else:
            assert [f.confidence for f in findings] == [Confidence.FIRM]
            assert untested == []

    async def test_a_long_list_costs_few_requests(self) -> None:
        rows = [{"id": n, "owner": "asha", "address": "x" * n} for n in range(100, 400)]
        api = Api(broken=True, rows=rows, me=False, hide_owner=True)
        await check(api, LIST)
        read = {path for _, path, _ in api.requests if path.startswith("/orders/")}
        assert len(read - {"/orders/1"}) <= MAX_OBJECTS
        assert len(api.requests) <= 16

    @pytest.mark.parametrize(
        ("data", "count"),
        [
            ([{"id": 1}], 1),
            (["a", "b"], 2),
            ({"orders": [{"id": 1}, {"id": 2}]}, 2),
            ({"data": {"orders": [{"id": 1}]}}, 1),
            ({"_embedded": {"orders": [{"id": 1}]}, "page": {}}, 1),
            ({"items": []}, 0),
            ({"tags": ["x"]}, 0),
            ("text", 0),
            (None, 0),
        ],
    )
    def test_listed_items(self, data: Any, count: int) -> None:
        assert len(listed_items(data)) == count

    @pytest.mark.parametrize(
        ("entry", "parameter", "expected"),
        [
            ({"id": 5}, "order_id", "5"),
            ({"orderId": "A-1", "id": 9}, "order_id", "A-1"),
            ({"number": "N7"}, "orderNumber", "N7"),
            ({"uuid": "u-1", "name": "x"}, "id", "u-1"),
            ({"paid": True, "name": "x"}, "order_id", None),
            ({"id": "../../etc/passwd"}, "order_id", None),
            ({"id": None}, "id", None),
            ("plain-id", "id", "plain-id"),
        ],
    )
    def test_object_id(self, entry: Any, parameter: str, expected: str | None) -> None:
        assert object_id(entry, parameter, "orders") == expected


def test_reasons_never_quote_the_target() -> None:
    """Reasons go into CI logs: they name operations, not response content."""
    import asyncio

    rows = [{"id": "secret-7", "owner": "asha", "address": "x"}]
    api = Api(broken=True, rows=rows, me=False, hide_owner=True)
    _, untested = asyncio.run(check(api, LIST))
    assert untested
    assert "secret-7" not in json.dumps([u.reason for u in untested])
