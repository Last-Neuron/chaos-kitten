"""Where MCP findings are located (EngineContext.locate_mcp / add_finding)."""

from __future__ import annotations

import pytest

from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.events import EventBus
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.models.surface import ApiSurface, Endpoint, McpTool
from tests.engine._support import make_config

ABSOLUTE = "http://tools.test:9000/mcp"


def _endpoints(server: str) -> list[Endpoint]:
    path = server.split(":9000", 1)[-1] if "://" in server else server
    out = [
        Endpoint(
            method="POST",
            path=path,
            source="mcp",
            mcp=McpTool(endpoint=server, kind="server"),
        )
    ]
    for name in ("lookup_order", "lookup_user"):
        out.append(
            Endpoint(
                method="POST",
                path=path,
                source="mcp",
                mcp=McpTool(endpoint=server, kind="tool", name=name),
            )
        )
    return out


def _ctx(*servers: str) -> EngineContext:
    config = make_config()
    ctx = EngineContext(
        config=config,
        scan_id="scan-1",
        result=ScanResult(id="scan-1", target=config.target.base_url),
        events=EventBus(),
    )
    endpoints = [e for s in servers for e in _endpoints(s)]
    endpoints.append(Endpoint(method="GET", path="/users"))
    ctx.set_surface(ApiSurface(title="t", endpoints=endpoints))
    return ctx


def _exchange(path: str, key: str) -> Exchange:
    return Exchange(
        spec=RequestSpec(method="POST", path=path, tags={"endpoint": key}),
        response=ResponseRecord(status=200, body="{}"),
    )


def _finding(path: str, *keys: str, parameter: str | None = None) -> Finding:
    return Finding(
        rule_id="sqli.error",
        title="t",
        category="injection",
        severity=Severity.HIGH,
        method="POST",
        path=path,
        parameter=parameter,
        evidence=Evidence(summary="s", exchanges=[_exchange(path, k) for k in keys]),
    )


def test_a_tool_finding_is_located_on_the_tool() -> None:
    ctx = _ctx("/mcp")
    finding = _finding(
        "/mcp", "POST /mcp#tool.lookup_order", parameter="params.arguments.id"
    )
    located = ctx.locate_mcp(finding)
    assert located.path == "/mcp#tool.lookup_order"
    assert located.endpoint == "POST /mcp#tool.lookup_order"
    assert located.id == located.fingerprint() != finding.id
    assert ctx.locate_mcp(finding).id == located.id  # deterministic


async def test_two_tools_with_the_same_argument_stay_two_findings() -> None:
    ctx = _ctx("/mcp")
    for tool in ("lookup_order", "lookup_user"):
        await ctx.add_finding(
            _finding("/mcp", f"POST /mcp#tool.{tool}", parameter="params.arguments.id")
        )
    assert sorted(f.path for f in ctx.findings.values()) == [
        "/mcp#tool.lookup_order",
        "/mcp#tool.lookup_user",
    ]


@pytest.mark.parametrize("reported", [ABSOLUTE, "/mcp"])
def test_absolute_endpoints_get_one_path_form(reported: str) -> None:
    """Passive checks report the request path (absolute), active ones the URL path."""
    ctx = _ctx(ABSOLUTE)
    server = ctx.locate_mcp(_finding(reported, f"POST {ABSOLUTE}"))
    assert server.path == ABSOLUTE
    tool = ctx.locate_mcp(_finding(reported, f"POST {ABSOLUTE}#tool.lookup_user"))
    assert tool.path == f"{ABSOLUTE}#tool.lookup_user"
    assert tool.endpoint == f"POST {ABSOLUTE}#tool.lookup_user"


async def test_passive_findings_stay_on_the_server() -> None:
    """A missing header on a tools/call response is about the server, not the tool."""
    ctx = _ctx(ABSOLUTE)
    stored = await ctx.add_finding(
        _finding(ABSOLUTE, f"POST {ABSOLUTE}#tool.lookup_order"), passive=True
    )
    assert stored.path == ABSOLUTE
    stored = await ctx.add_finding(
        _finding("/mcp", f"POST {ABSOLUTE}#tool.lookup_user"), passive=True
    )
    assert stored.path == ABSOLUTE
    assert len(ctx.findings.values()) == 1


def test_findings_that_are_not_about_one_mcp_tool_keep_their_location() -> None:
    ctx = _ctx("/mcp", ABSOLUTE)
    both_tools = _finding(
        "/mcp", "POST /mcp#tool.lookup_order", "POST /mcp#tool.lookup_user"
    )
    assert ctx.locate_mcp(both_tools).path == "/mcp"  # the server, not a tool
    two_servers = _finding("/mcp", "POST /mcp#tool.lookup_order", f"POST {ABSOLUTE}")
    assert ctx.locate_mcp(two_servers) == two_servers
    elsewhere = _finding("/redirected", "POST /mcp#tool.lookup_order")
    assert ctx.locate_mcp(elsewhere) == elsewhere
    rest = _finding("/users", "GET /users")
    assert ctx.locate_mcp(rest) == rest
    located = _finding("/mcp#tool.lookup_user", "POST /mcp#tool.lookup_order")
    assert ctx.locate_mcp(located) == located


def test_an_explicit_id_is_kept() -> None:
    ctx = _ctx("/mcp")
    finding = _finding("/mcp", "POST /mcp#tool.lookup_order").model_copy(
        update={"id": "custom"}
    )
    assert ctx.locate_mcp(finding).id == "custom"
