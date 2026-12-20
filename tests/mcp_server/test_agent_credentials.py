"""Credentials in ``scan_api``: the agent's identities and the human's ``--config``.

Regression tests for three review findings:

* an agent-supplied login flow could use any method (``DELETE``, ``PURGE``)
  and its request skipped the safety policy;
* an agent-supplied credential named like a method override
  (``X-HTTP-Method-Override: DELETE``, ``?_method=DELETE``) turned every
  request into a delete in safe mode;
* the human's ``--config`` credentials (identities, headers with ``${ENV}``
  secrets) were merged under *any* target the agent picked, so a scan of an
  agent-run listener received them.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from chaos_kitten.mcp_server.scans import ScanService
from chaos_kitten.mcp_server.tools import ChaosKittenTools, ToolInputError
from tests.mcp_server._support import FAST_SCAN_DEFAULTS, FakeEngines
from tests.mcp_server._target import RunningTarget

MakeTools = Callable[..., ChaosKittenTools]

HOME = "http://127.0.0.1:9"
#: Placeholder values only: what matters is where they are (not) sent.
HUMAN_DEFAULTS: dict[str, Any] = {
    **FAST_SCAN_DEFAULTS,
    "target": {
        "base_url": f"{HOME}/api",
        "headers": {"X-Review-Key": "human-header-value"},
        "postman_environment": "./staging.postman_environment.json",
    },
    "auth": {
        "identities": {"default": {"type": "bearer", "token": "human-token-value"}}
    },
}


def login(**flow: Any) -> dict[str, Any]:
    return {"default": {"type": "login", "login": {"path": "/login", **flow}}}


# ------------------------------------------------------ agent identities


@pytest.mark.parametrize("method", ["DELETE", "purge", "PUT", "PATCH", "OPTIONS"])
async def test_login_methods_other_than_get_or_post_are_refused(
    make_tools: MakeTools, method: str
) -> None:
    tools = make_tools(allow_destructive=True)
    with pytest.raises(ToolInputError, match="login.method must be GET or POST"):
        await tools.build_scan_config(
            target=HOME, identities=login(method=method), destructive=True
        )


@pytest.mark.parametrize("method", ["GET", "post"])
async def test_get_and_post_logins_are_accepted(
    make_tools: MakeTools, method: str
) -> None:
    config = await make_tools().build_scan_config(
        target=HOME, identities=login(method=method)
    )
    flow = config.auth.identities["default"].login
    assert flow is not None and flow.method == method


OVERRIDE_IDENTITIES: dict[str, dict[str, Any]] = {
    "header": {"type": "api_key", "name": "X-HTTP-Method-Override", "value": "DELETE"},
    "query": {
        "type": "api_key",
        "name": "_method",
        "value": "DELETE",
        "location": "query",
    },
    "cookie": {"type": "cookie", "cookies": {"_method": "DELETE"}},
    "login-header": login(header_name="X-HTTP-Method", header_prefix="")["default"],
}


@pytest.mark.parametrize("case", sorted(OVERRIDE_IDENTITIES))
async def test_override_named_credentials_are_refused_in_safe_mode(
    make_tools: MakeTools, case: str
) -> None:
    identities = {"default": OVERRIDE_IDENTITIES[case]}
    with pytest.raises(ToolInputError, match="HTTP method override"):
        await make_tools().build_scan_config(target=HOME, identities=identities)
    allowed = make_tools(allow_destructive=True)
    with pytest.raises(ToolInputError, match="HTTP method override"):
        await allowed.build_scan_config(target=HOME, identities=identities)
    config = await allowed.build_scan_config(
        target=HOME, identities=identities, destructive=True
    )
    assert config.safety.destructive_mode


# ----------------------------------------------- the human's --config


@pytest.mark.parametrize("target", [HOME, f"{HOME}/v2", "http://127.0.0.1:9/"])
async def test_config_credentials_are_used_for_the_config_origin(
    make_tools: MakeTools, target: str
) -> None:
    tools = make_tools(scan_defaults=HUMAN_DEFAULTS)
    notes: list[str] = []
    config = await tools.build_scan_config(target=target, notes=notes)
    assert config.auth.identities["default"].type == "bearer"
    assert config.target.headers == {"X-Review-Key": "human-header-value"}
    assert config.target.postman_environment is not None
    assert notes == []


@pytest.mark.parametrize(
    "target",
    [
        "http://127.0.0.1:9999",
        "http://localhost:9",
        "https://127.0.0.1:9",
        "http://10.1.2.3:9",
    ],
)
async def test_config_credentials_are_dropped_for_other_origins(
    make_tools: MakeTools, target: str
) -> None:
    tools = make_tools(scan_defaults=HUMAN_DEFAULTS)
    notes: list[str] = []
    config = await tools.build_scan_config(
        target=target,
        identities={"user_b": {"type": "bearer", "token": "agent-test-token"}},
        notes=notes,
    )
    assert set(config.auth.identities) == {"user_b"}  # the agent's own stay
    assert config.target.headers == {}
    assert config.target.postman_environment is None
    assert config.executor.rate_limit == 1000  # other defaults still apply
    assert len(notes) == 1
    assert "were not used for this target" in notes[0]
    assert "http://127.0.0.1:9" in notes[0]
    assert "human-" not in notes[0]
    # The human's defaults are untouched for the next scan.
    again = await tools.build_scan_config(target=HOME)
    assert again.target.headers == {"X-Review-Key": "human-header-value"}


async def test_config_credentials_without_a_base_url_are_never_used(
    make_tools: MakeTools,
) -> None:
    defaults = {**HUMAN_DEFAULTS, "target": {"headers": {"X-Review-Key": "v"}}}
    notes: list[str] = []
    config = await make_tools(scan_defaults=defaults).build_scan_config(
        target=HOME, notes=notes
    )
    assert config.auth.identities == {}
    assert config.target.headers == {}
    assert notes and "sets no target.base_url" in notes[0]


async def test_config_without_credentials_adds_no_note(make_tools: MakeTools) -> None:
    notes: list[str] = []
    await make_tools().build_scan_config(target="http://127.0.0.1:9999", notes=notes)
    assert notes == []


async def test_scan_api_reports_dropped_config_credentials(
    make_tools: MakeTools,
) -> None:
    engines = FakeEngines()
    probe = make_tools(scan_defaults=HUMAN_DEFAULTS)
    service = ScanService(probe.settings, probe.guard, engine_factory=engines)
    tools = make_tools(scan_defaults=HUMAN_DEFAULTS, service=service)
    running = await tools.scan_api(target="http://127.0.0.1:9999", wait_seconds=0)
    config = engines.engines[0].config
    assert config.auth.identities == {}
    assert config.target.headers == {}
    assert any("--config" in n for n in running["scan"]["notes"])
    engines.engines[0].release.set()
    done = await tools.get_scan(running["scan"]["scan_id"], wait_seconds=30)
    assert done["scan"]["status"] == "completed"
    assert any("--config" in n for n in done["scan"]["notes"])
    home = await tools.scan_api(target=HOME, wait_seconds=0)
    assert home["scan"]["notes"] == []
    assert engines.engines[1].config.auth.identities["default"].type == "bearer"
    engines.engines[1].release.set()
    await tools.service.shutdown(timeout=5)


# --------------------------------------------- real scans of the test target


async def test_login_request_cannot_call_a_destructive_mcp_tool(
    make_tools: MakeTools, live_target: RunningTarget
) -> None:
    tools = make_tools(max_concurrent_scans=1)
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "purge_notes", "arguments": {}},
    }
    out = await tools.scan_api(
        target=live_target.url,
        mcp_endpoints=["/mcp"],
        profiles=["sqli"],
        intensity="low",
        identities=login(path="/mcp", body=call, token_path="result.content"),
        wait_seconds=120,
    )
    scan = out["scan"]
    assert scan["status"] != "completed", scan
    errors = " ".join(scan["untrusted_target_data"]["errors"])
    assert "refused by the safety policy" in errors
    assert "purge_notes" not in live_target.state.mcp.called()
    assert live_target.state.mcp.requests == []


async def test_login_request_obeys_the_config_exclude_paths(
    make_tools: MakeTools, live_target: RunningTarget
) -> None:
    defaults = {**FAST_SCAN_DEFAULTS, "safety": {"exclude_paths": ["/mcp*"]}}
    tools = make_tools(scan_defaults=defaults, max_concurrent_scans=1)
    out = await tools.scan_api(
        target=live_target.url,
        profiles=["sqli"],
        intensity="low",
        identities=login(path="/mcp", body={"user": "kitten"}),
        wait_seconds=120,
    )
    assert out["scan"]["status"] != "completed"
    assert "exclude pattern" in " ".join(out["scan"]["untrusted_target_data"]["errors"])
    assert live_target.state.mcp.requests == []
