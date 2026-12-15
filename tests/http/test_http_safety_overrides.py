"""Non-destructive mode: a method override in *any* carrier is blocked."""

from __future__ import annotations

import time

import pytest

from chaos_kitten.http.safety import SafetyPolicy, method_overrides
from chaos_kitten.models.http import (
    ErrorKind,
    FilePart,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestSpec,
)

from .conftest import MockServer, executor_for, make_config

MULTIPART_RAW = (
    "--b\r\n"
    'Content-Disposition: form-data; name="title"\r\n\r\n'
    "hello\r\n"
    "--b\r\n"
    'Content-Disposition: form-data; name="_method"\r\n'
    "Content-Type: text/plain\r\n\r\n"
    "DELETE\r\n"
    "--b--\r\n"
)

DELETE_CARRIERS: dict[str, dict[str, object]] = {
    "json": {"body": JsonBody(value={"_method": "DELETE", "name": "x"})},
    "json-nested": {"body": JsonBody(value={"user": {"_method": "delete"}})},
    "multipart": {"body": MultipartBody(fields=[("_method", "DELETE")])},
    "multipart-with-file": {
        "body": MultipartBody(
            fields=[("_method", "PURGE")],
            files=[FilePart(field="f", filename="a.txt", content="x")],
        )
    },
    "path-query": {"path": "/items/1?_method=DELETE"},
    "query-encoded-key": {"query": [("%5Fmethod", "DELETE")]},
    "graphql-variables": {
        "body": GraphQLBody(query="{a}", variables={"_method": "DELETE"})
    },
    "raw-form": {
        "body": RawBody(
            content="a=1&_method=DELETE",
            content_type="application/x-www-form-urlencoded",
        )
    },
    "raw-form-encoded-key": {
        "body": RawBody(
            content="%5Fmethod=DELETE", content_type="application/x-www-form-urlencoded"
        )
    },
    "raw-json": {
        "body": RawBody(
            content='{"_method": "DELETE"}', content_type="application/json"
        )
    },
    "raw-json-escaped-key": {
        "body": RawBody(
            content='{"\\u005fmethod": "DELETE"}', content_type="application/json"
        )
    },
    "raw-json-as-text": {
        "body": RawBody(content='{"_method":"DELETE"}', content_type="text/plain")
    },
    "raw-multipart": {
        "body": RawBody(
            content=MULTIPART_RAW, content_type="multipart/form-data; boundary=b"
        )
    },
    "header-x-http-method": {"headers": {"X-HTTP-Method": "DELETE"}},
    "header-comma-list": {"headers": {"X-HTTP-Method-Override": "DELETE, GET"}},
    "header-lowercase": {"headers": {"x-method-override": "purge"}},
    "salesforce": {"query": [("_HttpMethod", "DELETE")]},
}


@pytest.mark.parametrize("kw", DELETE_CARRIERS.values(), ids=DELETE_CARRIERS.keys())
def test_destructive_override_blocked_in_every_carrier(kw: dict[str, object]) -> None:
    kw = dict(kw)
    spec = RequestSpec(method="POST", path=str(kw.pop("path", "/items/1")), **kw)  # type: ignore[arg-type]
    decision = SafetyPolicy().check(spec)
    assert not decision.allowed and decision.kind == ErrorKind.SAFETY_BLOCKED
    assert "method override" in decision.reason
    assert SafetyPolicy(destructive_mode=True).check(spec).allowed


def test_final_query_is_checked() -> None:
    spec = RequestSpec(method="GET", path="/items/{id}", path_params={"id": "1"})
    assert not SafetyPolicy().check(spec, query="x=1&_method=DELETE").allowed
    assert SafetyPolicy().check(spec, query="x=1&method=DELETE").allowed


@pytest.mark.parametrize(
    "kw",
    [
        {"headers": {"X-HTTP-Method-Override": "PUT"}},
        {"body": JsonBody(value={"_method": "PATCH"})},
        {
            "body": JsonBody(value={"method": "DELETE", "action": "delete"})
        },  # not a carrier
        {"body": JsonBody(value=[{"_method": "DELETE"}])},  # arrays are not merged
        {"body": JsonBody(value={"_method": ["DELETE"]})},  # not a string
        {
            "body": RawBody(
                content="please delete _method docs", content_type="text/plain"
            )
        },
        {"body": RawBody(content="{not json", content_type="application/json")},
        {"query": [("q", "_method=DELETE")]},  # a *value* that looks like one
        {"body": FormBody(fields=[("comment", "X-HTTP-Method-Override: DELETE")])},
    ],
)
def test_harmless_requests_still_allowed(kw: dict[str, object]) -> None:
    spec = RequestSpec(method="POST", path="/items/1", **kw)  # type: ignore[arg-type]
    assert SafetyPolicy().check(spec).allowed


def test_method_overrides_lists_every_value() -> None:
    spec = RequestSpec(
        method="POST",
        path="/x?_method=PUT",
        headers={"X-HTTP-Method-Override": "patch"},
        body=FormBody(fields=[("_method", "DELETE")]),
    )
    assert method_overrides(spec) == ["PATCH", "PUT", "DELETE"]


def test_override_scan_is_bounded() -> None:
    hostile = [
        RawBody(
            content="Content-Disposition: name=\n" * 80_000,
            content_type="multipart/form-data",
        ),
        RawBody(content="{" + '"a":{' * 50_000, content_type="application/json"),
        RawBody(content="&_method=" * 250_000, content_type="text/plain"),
    ]
    start = time.perf_counter()
    for body in hostile:
        SafetyPolicy().check(RequestSpec(method="POST", path="/x", body=body))
    assert time.perf_counter() - start < 0.5 * len(hostile)


async def test_executor_never_sends_overridden_delete() -> None:
    server = MockServer()
    async with executor_for(server, make_config()) as http:
        blocked = await http.send(
            RequestSpec(
                method="POST",
                path="/items/1",
                body=JsonBody(value={"_method": "DELETE"}),
            )
        )
        allowed = await http.send(
            RequestSpec(
                method="POST", path="/items/1", body=JsonBody(value={"name": "x"})
            )
        )
    assert blocked.error_kind == ErrorKind.SAFETY_BLOCKED and blocked.response is None
    assert allowed.error_kind == ErrorKind.NONE
    assert len(server.seen) == 1 and server.last.json() == {"name": "x"}
