"""MCP request building, injection points, destructive detection and planning."""

from __future__ import annotations

from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.ingest.mcp import (
    MCP_ACCEPT,
    MCP_ENDPOINT_TAG,
    mcp_surface,
    server_endpoint,
    tool_endpoints,
)
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.http import JsonBody
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning import build_plan
from chaos_kitten.planning.planner import (
    MCP_TOOL_EXCLUDED_CHECKS,
    SKIP_MCP_STATE,
    endpoint_skip_reason,
    select_endpoints,
)
from chaos_kitten.planning.requests import (
    build_baseline_request,
    inject,
    injection_points,
    is_destructive,
    mcp_may_change_state,
)
from chaos_kitten.profiles import load_profiles

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def _tool(
    name: str,
    annotations: dict[str, Any] | None = None,
    properties: dict[str, Any] | None = None,
    *,
    title: str | None = None,
    endpoint: str = "/mcp",
) -> Endpoint:
    raw: dict[str, Any] = {
        "name": name,
        "description": "A tool.",
        "inputSchema": {
            "type": "object",
            "properties": properties if properties is not None else {},
            "required": sorted(properties or {})[:1],
        },
        "annotations": READ_ONLY if annotations is None else annotations,
    }
    if title:
        raw["title"] = title
    endpoints, warnings = tool_endpoints([raw], endpoint=endpoint)
    assert not warnings
    return endpoints[0]


WEATHER = {
    "city": {"type": "string", "examples": ["Paris"]},
    "options": {
        "type": "object",
        "properties": {"unit": {"type": "string", "enum": ["c", "f"]}},
    },
    "days": {"type": "integer"},
}


def _config(**over: Any) -> ChaosKittenConfig:
    raw: dict[str, Any] = {
        "target": {"base_url": "http://mcp.test"},
        "llm": {"provider": "none"},
    }
    raw.update(over)
    return ChaosKittenConfig.model_validate(raw)


# ------------------------------------------------------------------ requests


def test_baseline_request_is_a_tools_call_envelope() -> None:
    endpoint = _tool("get_weather", properties=WEATHER)
    spec = build_baseline_request(endpoint)
    assert spec.method == "POST" and spec.path == "/mcp"
    assert spec.headers == {"Accept": MCP_ACCEPT}
    assert spec.tags == {
        "endpoint": "POST /mcp#tool.get_weather",
        MCP_ENDPOINT_TAG: "/mcp",
    }
    assert not spec.destructive
    assert isinstance(spec.body, JsonBody)
    body = spec.body.value
    assert body["jsonrpc"] == "2.0" and body["method"] == "tools/call"
    assert body["params"]["name"] == "get_weather"
    arguments = body["params"]["arguments"]
    assert arguments["city"] == "Paris"
    assert arguments["options"]["unit"] in ("c", "f")


def test_absolute_endpoint_and_server_request() -> None:
    endpoint = _tool("echo", endpoint="http://mcp.test/secure")
    spec = build_baseline_request(endpoint)
    assert spec.path == "http://mcp.test/secure"
    assert spec.tags[MCP_ENDPOINT_TAG] == "http://mcp.test/secure"
    server = server_endpoint("/mcp")
    listing = build_baseline_request(server)
    assert isinstance(listing.body, JsonBody)
    assert listing.body.value["method"] == "tools/list"
    assert not listing.destructive and not is_destructive(server)
    assert injection_points(server, listing) == []


@pytest.mark.parametrize(
    ("name", "annotations", "title", "destructive"),
    [
        ("get_weather", READ_ONLY, None, False),
        ("get_weather", {"readOnlyHint": True}, None, False),
        ("get_weather", {}, None, True),  # readOnlyHint defaults to false
        ("get_weather", {"readOnlyHint": False}, None, True),
        ("get_weather", {"readOnlyHint": True, "destructiveHint": True}, None, True),
        ("delete_note", READ_ONLY, None, True),  # the name is checked as well
        ("notesPurge", READ_ONLY, None, True),
        ("tidy", READ_ONLY, "Shut down the server", True),
        ("list_deleted_items", READ_ONLY, None, False),
    ],
)
def test_destructive_tools(
    name: str, annotations: dict[str, Any], title: str | None, destructive: bool
) -> None:
    endpoint = _tool(name, annotations, title=title)
    assert endpoint.mcp is not None
    assert mcp_may_change_state(endpoint.mcp) is destructive
    assert is_destructive(endpoint) is destructive
    assert build_baseline_request(endpoint).destructive is destructive


def test_injection_points_are_tool_arguments_only() -> None:
    endpoint = _tool("get_weather", properties=WEATHER)
    spec = build_baseline_request(endpoint)
    points = injection_points(endpoint, spec)
    names = {p.name: p.json_type for p in points}
    assert names == {
        "/params/arguments/city": "string",
        "/params/arguments/options/unit": "string",
        "/params/arguments/days": "integer",
    }
    assert all(p.location == ParamLocation.BODY for p in points)
    attacked = inject(spec, points[0], "' OR 1=1--")
    assert isinstance(attacked.body, JsonBody)
    assert attacked.body.value["params"]["arguments"]["city"] == "' OR 1=1--"
    assert attacked.body.value["params"]["name"] == "get_weather"
    assert attacked.tags[MCP_ENDPOINT_TAG] == "/mcp"
    no_args = _tool("ping")
    assert injection_points(no_args, build_baseline_request(no_args)) == []


# ------------------------------------------------------------------- planning


def _surface() -> ApiSurface:
    endpoints = [
        server_endpoint("/mcp"),
        _tool("get_weather", properties={"city": {"type": "string"}}),
        _tool("fetch_url", properties={"url": {"type": "string"}}),
        _tool("purge_notes", {"readOnlyHint": False, "destructiveHint": True}),
        _tool("update_profile", {}, properties={"name": {"type": "string"}}),
    ]
    return mcp_surface(endpoints)


def test_state_changing_tools_are_skipped_in_safe_mode() -> None:
    surface = _surface()
    config = _config()
    selected, skipped = select_endpoints(surface, config)
    assert skipped == {
        "POST /mcp#tool.purge_notes": SKIP_MCP_STATE,
        "POST /mcp#tool.update_profile": SKIP_MCP_STATE,
    }
    assert SKIP_MCP_STATE == "mcp tool may change state; use --allow-destructive"
    assert [e.key for e in selected] == [
        "POST /mcp",
        "POST /mcp#tool.get_weather",
        "POST /mcp#tool.fetch_url",
    ]
    destructive = _config(safety={"destructive_mode": True})
    assert endpoint_skip_reason(surface.endpoints[3], destructive) is None
    selected, skipped = select_endpoints(surface, destructive)
    assert not skipped and len(selected) == 5


def test_plan_targets_tool_arguments_and_the_server_endpoint() -> None:
    surface = _surface()
    profiles = load_profiles()
    plan = build_plan(surface, profiles, _config(scan={"intensity": "high"}))
    by_endpoint: dict[str, set[str]] = {}
    for case in plan.cases:
        by_endpoint.setdefault(case.endpoint_key, set()).add(case.check)
    # Tools: injection checks on their arguments, never endpoint-level checks.
    endpoint_level = {
        "auth_missing",
        "bola",
        "mass_assignment",
        "rate_limit",
        "jwt",
        "cors",
        "http_methods",
        "mcp_auth_missing",
    }
    for key in ("POST /mcp#tool.get_weather", "POST /mcp#tool.fetch_url"):
        assert by_endpoint[key] and not by_endpoint[key] & endpoint_level
    assert "ssrf" in by_endpoint["POST /mcp#tool.fetch_url"]
    assert "sqli" in by_endpoint["POST /mcp#tool.get_weather"]
    # JSON-RPC answers are never rendered as HTML nor redirects.
    for key in ("POST /mcp#tool.get_weather", "POST /mcp#tool.fetch_url"):
        assert not by_endpoint[key] & MCP_TOOL_EXCLUDED_CHECKS
    assert MCP_TOOL_EXCLUDED_CHECKS == {"xss", "open_redirect"}
    # The server pseudo-operation: only MCP-aware endpoint checks.
    assert by_endpoint["POST /mcp"] <= {"mcp_auth_missing", "cors", "http_methods"}
    assert "mcp_auth_missing" in by_endpoint["POST /mcp"]
    for case in plan.cases:
        if case.injection is not None:
            assert case.injection.name.startswith("/params/arguments/")
    assert "POST /mcp#tool.purge_notes" not in by_endpoint
    assert plan.skipped["POST /mcp#tool.purge_notes"] == SKIP_MCP_STATE


def test_mcp_auth_check_is_never_planned_on_rest_endpoints() -> None:
    surface = ApiSurface(
        endpoints=[Endpoint(method="GET", path="/items", response_codes=["200"])]
    )
    plan = build_plan(surface, load_profiles(), _config(scan={"intensity": "high"}))
    assert all(case.check != "mcp_auth_missing" for case in plan.cases)
