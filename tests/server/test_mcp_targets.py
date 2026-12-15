"""MCP servers as scan targets through the REST API.

* ``POST /scans`` accepts ``mcp_endpoints`` (``target.mcp_endpoints``), also
  without a spec (an MCP-only scan);
* ``GET /scans/{id}`` labels MCP coverage entries with the server and tool;
* ``POST /specs/preview`` lists MCP tools live through the scan's scoped
  HTTP client (``initialize`` + ``tools/list`` only, never ``tools/call``).

MCP traffic goes to the in-test server of :mod:`tests._mcp_server` (an ASGI
app behind ``httpx.ASGITransport``): no socket, no network.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.scan import EndpointCoverage, ScanResult, ScanStatus
from chaos_kitten.server.mcp_targets import (
    PREVIEW_MAX_REQUESTS,
    configured_mcp_endpoints,
    label_result,
    mcp_ref,
    preview_config,
)
from chaos_kitten.server.schemas import McpRef
from tests._mcp_server import BASE_URL as MCP_TARGET
from tests._mcp_server import Endpoint, McpServer, config_for
from tests.server._support import SPEC_TEXT, TARGET, parse_sse
from tests.server.conftest import Harness, HarnessFactory

#: An obviously fake bearer token for the authenticated MCP server.
MCP_TOKEN = "test-token-not-a-secret"


def _factory(server: McpServer) -> Any:
    def build(config: ChaosKittenConfig, **kwargs: Any) -> HttpExecutor:
        return server.executor(config, **kwargs)

    return build


async def _mcp_harness(make_harness: HarnessFactory, server: McpServer) -> Harness:
    return await make_harness(manager_kwargs={"executor_factory": _factory(server)})


async def _preview(harness: Harness, **body: Any) -> httpx.Response:
    return await harness.client.post("/api/v1/specs/preview", json=body)


def _locs(response: httpx.Response) -> list[list[Any]]:
    return [d["loc"] for d in response.json()["error"].get("details") or []]


# ------------------------------------------------------------ scan requests


async def test_mcp_endpoints_reach_the_scan_config(harness: Harness) -> None:
    created = await harness.submit(mcp_endpoints=["/mcp", " /tools/mcp ", "/mcp"])
    await harness.wait_done(created["id"])
    config = harness.engines.engines[0].config
    assert config.target.mcp_endpoints == ["/mcp", "/tools/mcp"]
    assert config.target.spec is not None  # the spec still comes along


async def test_mcp_only_scan_needs_no_spec(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans", json={"target": TARGET, "mcp_endpoints": ["/mcp"]}
    )
    assert response.status_code == 202, response.text
    await harness.wait_done(response.json()["id"])
    config = harness.engines.engines[0].config
    assert config.target.spec is None
    assert config.target.mcp_endpoints == ["/mcp"]


@pytest.mark.parametrize(
    "endpoints",
    [
        ["mcp"],  # not a path
        ["//evil.test/mcp"],  # protocol-relative
        ["/mcp#tool.x"],  # fragment
        ["/m cp"],  # whitespace
        ["ftp://api.test/mcp"],
        [""],
    ],
)
async def test_invalid_mcp_endpoints_are_422_on_the_field(
    harness: Harness, endpoints: list[str]
) -> None:
    response = await harness.client.post(
        "/api/v1/scans", json={"target": TARGET, "mcp_endpoints": endpoints}
    )
    assert response.status_code == 422, response.text
    assert any(loc[:2] == ["body", "mcp_endpoints"] for loc in _locs(response))
    assert harness.engines.engines == []


async def test_too_many_mcp_endpoints_are_422(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={"target": TARGET, "mcp_endpoints": [f"/mcp{i}" for i in range(21)]},
    )
    assert response.status_code == 422


async def test_absolute_mcp_urls_must_be_in_scope(harness: Harness) -> None:
    body = {"target": TARGET, "mcp_endpoints": ["https://tools.test/mcp"]}
    refused = await harness.client.post("/api/v1/scans", json=body)
    assert refused.status_code == 422, refused.text
    assert "allowed_domains" in refused.json()["error"]["message"]

    allowed = await harness.client.post(
        "/api/v1/scans",
        json={**body, "safety": {"allowed_domains": ["tools.test"]}},
    )
    assert allowed.status_code == 202, allowed.text
    await harness.wait_done(allowed.json()["id"])
    assert harness.engines.engines[0].config.target.mcp_endpoints == [
        "https://tools.test/mcp"
    ]


# -------------------------------------------------------- coverage labelling


def test_mcp_ref_recognises_tools_and_configured_servers() -> None:
    endpoints = ["/mcp", "https://tools.test/v1/mcp"]
    assert mcp_ref("POST /mcp#tool.read_file", "POST", "/mcp", endpoints) == McpRef(
        endpoint="/mcp", kind="tool", tool="read_file"
    )
    assert mcp_ref("POST /mcp", "POST", "/mcp", endpoints) == McpRef(
        endpoint="/mcp", kind="server"
    )
    # An absolute endpoint: coverage uses its URL path, the label the configured URL.
    assert mcp_ref("POST /v1/mcp", "POST", "/v1/mcp", endpoints) == McpRef(
        endpoint="https://tools.test/v1/mcp", kind="server"
    )
    assert mcp_ref(
        "POST /v1/mcp#tool.ns:search@2", "POST", "/v1/mcp", endpoints
    ) == McpRef(endpoint="https://tools.test/v1/mcp", kind="tool", tool="ns:search@2")
    # Tool keys are recognised even when the configuration is unknown.
    assert mcp_ref("POST /mcp#tool.x", "POST", "/mcp", []) == McpRef(
        endpoint="/mcp", kind="tool", tool="x"
    )


@pytest.mark.parametrize(
    ("key", "method", "path", "endpoints"),
    [
        ("POST /mcp", "POST", "/mcp", []),  # a REST operation that happens to be /mcp
        ("GET /mcp", "GET", "/mcp", ["/mcp"]),
        ("POST /users", "POST", "/users", ["/mcp"]),
        ("GET /mcp#tool.x", "GET", "/mcp", ["/mcp"]),
        ("query user", "POST", "/graphql", ["/mcp"]),
    ],
)
def test_mcp_ref_leaves_other_endpoints_alone(
    key: str, method: str, path: str, endpoints: list[str]
) -> None:
    assert mcp_ref(key, method, path, endpoints) is None


def test_configured_mcp_endpoints_reads_stored_configs() -> None:
    assert configured_mcp_endpoints({"target": {"mcp_endpoints": ["/mcp", 3, ""]}}) == [
        "/mcp"
    ]
    assert configured_mcp_endpoints({"target": {}}) == []
    assert configured_mcp_endpoints(None) == []
    assert configured_mcp_endpoints({"target": "nope"}) == []


def test_label_result_keeps_every_result_field() -> None:
    result = ScanResult(
        id="20261215-000000-abcdef",
        target=TARGET,
        status=ScanStatus.COMPLETED,
        warnings=["w"],
        coverage=[
            EndpointCoverage(key="GET /health", method="GET", path="/health"),
            EndpointCoverage(key="POST /mcp", method="POST", path="/mcp", requests=4),
            EndpointCoverage(
                key="POST /mcp#tool.purge_notes",
                method="POST",
                path="/mcp",
                skipped_reason="mcp tool may change state; use --allow-destructive",
            ),
        ],
    )
    detail = label_result(result, ["/mcp"])
    dumped = detail.model_dump(mode="json")
    original = result.model_dump(mode="json")
    for name, value in original.items():
        if name != "coverage":
            assert dumped[name] == value
    coverage = dumped["coverage"]
    assert [c["mcp"] for c in coverage] == [
        None,
        {"endpoint": "/mcp", "kind": "server", "tool": None},
        {"endpoint": "/mcp", "kind": "tool", "tool": "purge_notes"},
    ]
    assert coverage[1]["requests"] == 4
    assert coverage[2]["skipped_reason"].startswith("mcp tool may change state")


async def test_real_mcp_scan_through_the_api(make_harness: HarnessFactory) -> None:
    """The real engine scans an MCP server; the API labels the tools it found."""
    server = McpServer()
    harness = await make_harness(
        manager_kwargs={"engine_factory": None, "executor_factory": _factory(server)}
    )
    created = await harness.client.post(
        "/api/v1/scans",
        json={
            "name": "mcp",
            "target": MCP_TARGET,
            "mcp_endpoints": ["/mcp"],
            "intensity": "low",
            "executor": {"rate_limit": 1000, "retry": {"max_retries": 0}},
            "llm": {"provider": "none"},
        },
    )
    assert created.status_code == 202, created.text
    scan_id = created.json()["id"]
    events = await asyncio.wait_for(
        harness.client.get(f"/api/v1/scans/{scan_id}/events"), timeout=120
    )
    assert parse_sse(events.text)[-1].json()["data"]["status"] == "completed"

    result = (await harness.client.get(f"/api/v1/scans/{scan_id}")).json()
    assert result["status"] == "completed", result.get("errors")
    assert result["spec_source"] == "mcp:/mcp"
    labels = {c["key"]: c["mcp"] for c in result["coverage"]}
    assert labels["POST /mcp"] == {"endpoint": "/mcp", "kind": "server", "tool": None}
    tools = {
        label["tool"]
        for label in labels.values()
        if label is not None and label["kind"] == "tool"
    }
    assert {"get_weather", "lookup_order", "add_numbers", "purge_notes"} <= tools
    purge = next(
        c for c in result["coverage"] if c["key"] == "POST /mcp#tool.purge_notes"
    )
    assert purge["skipped_reason"] and purge["requests"] == 0
    assert "purge_notes" not in server.called()  # safe mode never calls it
    rules = {f["rule_id"] for f in result["findings"]}
    assert "mcp.tool-poisoning" in rules
    assert "sqli.error" in rules


# ------------------------------------------------------------------ preview


async def test_preview_lists_mcp_tools_without_calling_them(
    make_harness: HarnessFactory,
) -> None:
    server = McpServer(Endpoint(mode="sse", page_size=2))
    harness = await _mcp_harness(make_harness, server)
    response = await _preview(harness, base_url=MCP_TARGET, mcp_endpoints=["/mcp"])
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["spec_format"] == "mcp"
    assert preview["source"] is None
    by_key = {e["key"]: e for e in preview["endpoints"]}
    assert by_key["POST /mcp"]["mcp"] == {
        "endpoint": "/mcp",
        "kind": "server",
        "tool": None,
        "title": None,
        "read_only": False,
        "may_change_state": False,
        "server": "test-mcp 1.2.3",
        "protocol_version": "2025-06-18",
    }
    order = by_key["POST /mcp#tool.lookup_order"]
    assert order["method"] == "POST" and order["path"] == "/mcp"
    assert order["mcp"]["tool"] == "lookup_order"
    assert order["mcp"]["read_only"] is True
    assert order["mcp"]["may_change_state"] is False
    assert order["parameters"] == [
        {"name": "order_id", "location": "body", "required": True}
    ]
    assert by_key["POST /mcp#tool.purge_notes"]["mcp"]["may_change_state"] is True
    assert by_key["POST /mcp#tool.update_profile"]["mcp"]["may_change_state"] is True
    assert len(by_key) == 7  # the server + 6 tools, over 3 pages

    methods = server.methods()
    assert methods[:2] == ["initialize", "notifications/initialized"]
    assert set(methods) == {"initialize", "notifications/initialized", "tools/list"}
    assert server.calls == []
    first = server.requests[0]
    assert first.headers["accept"] == "application/json, text/event-stream"
    assert all(r.headers.get("mcp-session-id") for r in server.requests[1:])


async def test_preview_merges_mcp_tools_into_a_spec(
    make_harness: HarnessFactory,
) -> None:
    server = McpServer()
    harness = await _mcp_harness(make_harness, server)
    response = await _preview(
        harness, spec_content=SPEC_TEXT, base_url=MCP_TARGET, mcp_endpoints=["/mcp"]
    )
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["spec_format"].startswith("openapi")
    keys = {e["key"]: e["mcp"] for e in preview["endpoints"]}
    assert keys["GET /items"] is None
    assert keys["POST /mcp#tool.get_weather"]["tool"] == "get_weather"


async def test_preview_spec_with_failing_mcp_is_a_warning(
    make_harness: HarnessFactory,
) -> None:
    server = McpServer(Endpoint(token=MCP_TOKEN))
    harness = await _mcp_harness(make_harness, server)
    response = await _preview(
        harness, spec_content=SPEC_TEXT, base_url=MCP_TARGET, mcp_endpoints=["/mcp"]
    )
    assert response.status_code == 200, response.text
    preview = response.json()
    assert any("401" in w for w in preview["warnings"])
    assert "POST /mcp" in {e["key"] for e in preview["endpoints"]}


async def test_preview_uses_the_default_identity(make_harness: HarnessFactory) -> None:
    server = McpServer(Endpoint(token=MCP_TOKEN))
    harness = await _mcp_harness(make_harness, server)
    refused = await _preview(harness, base_url=MCP_TARGET, mcp_endpoints=["/mcp"])
    assert refused.status_code == 422, refused.text
    error = refused.json()["error"]
    assert "401" in error["message"] and "credentials" in error["message"]
    assert _locs(refused) == [["body", "mcp_endpoints"]]

    listed = await _preview(
        harness,
        base_url=MCP_TARGET,
        mcp_endpoints=["/mcp"],
        auth={"identities": {"default": {"type": "bearer", "token": MCP_TOKEN}}},
    )
    assert listed.status_code == 200, listed.text
    assert len(listed.json()["endpoints"]) == 7
    assert MCP_TOKEN not in listed.text
    sent = [r.headers.get("authorization") for r in server.requests]
    assert f"Bearer {MCP_TOKEN}" in sent


async def test_preview_needs_a_base_url_for_mcp(harness: Harness) -> None:
    response = await _preview(harness, mcp_endpoints=["/mcp"])
    assert response.status_code == 422
    assert _locs(response) == [["body", "base_url"]]
    with_spec = await _preview(harness, spec_content=SPEC_TEXT, mcp_endpoints=["/mcp"])
    assert with_spec.status_code == 422
    assert _locs(with_spec) == [["body", "base_url"]]


async def test_preview_validates_mcp_endpoints_like_a_scan(
    make_harness: HarnessFactory,
) -> None:
    server = McpServer()
    harness = await _mcp_harness(make_harness, server)
    bad = await _preview(harness, base_url=MCP_TARGET, mcp_endpoints=["mcp"])
    assert bad.status_code == 422
    assert any(loc[:2] == ["body", "mcp_endpoints"] for loc in _locs(bad))

    out_of_scope = await _preview(
        harness, base_url=MCP_TARGET, mcp_endpoints=["https://tools.test/mcp"]
    )
    assert out_of_scope.status_code == 422
    assert "allowed_domains" in out_of_scope.json()["error"]["message"]

    unknown = await _preview(
        harness, base_url=MCP_TARGET, mcp_endpoints=["/mcp"], tools="x"
    )
    assert unknown.status_code == 422
    assert server.requests == []


async def test_preview_absolute_mcp_url_with_allowed_domains(
    make_harness: HarnessFactory,
) -> None:
    server = McpServer()
    harness = await _mcp_harness(make_harness, server)
    response = await _preview(
        harness,
        base_url="http://api.test",
        mcp_endpoints=[f"{MCP_TARGET}/mcp"],
        allowed_domains=["mcp.test"],
    )
    assert response.status_code == 200, response.text
    server_entry = response.json()["endpoints"][0]
    assert server_entry["mcp"]["endpoint"] == f"{MCP_TARGET}/mcp"
    assert server_entry["path"] == "/mcp"


async def test_preview_honours_operator_dry_run(make_harness: HarnessFactory) -> None:
    server = McpServer()
    harness = await make_harness(
        manager_kwargs={"executor_factory": _factory(server)},
        scan_defaults={"safety": {"dry_run": True}},
    )
    response = await _preview(harness, base_url=MCP_TARGET, mcp_endpoints=["/mcp"])
    assert response.status_code == 200, response.text
    preview = response.json()
    assert [e["key"] for e in preview["endpoints"]] == ["POST /mcp"]
    assert any("dry run" in w for w in preview["warnings"])
    assert server.requests == []


async def test_preview_of_an_unreachable_mcp_server_is_422(
    make_harness: HarnessFactory,
) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    def build(config: ChaosKittenConfig, **kwargs: Any) -> HttpExecutor:
        return HttpExecutor(config, transport=httpx.MockTransport(refuse), **kwargs)

    harness = await make_harness(manager_kwargs={"executor_factory": build})
    response = await _preview(harness, base_url=MCP_TARGET, mcp_endpoints=["/mcp"])
    assert response.status_code == 422, response.text
    assert "unreachable" in response.json()["error"]["message"]


def test_preview_config_caps_the_request_budget() -> None:
    capped = preview_config(config_for(safety={"max_requests": 10_000}))
    assert capped.safety.max_requests == PREVIEW_MAX_REQUESTS
    small = preview_config(config_for(safety={"max_requests": 5}))
    assert small.safety.max_requests == 5
    unlimited = preview_config(config_for(safety={"max_requests": None}))
    assert unlimited.safety.max_requests == PREVIEW_MAX_REQUESTS
