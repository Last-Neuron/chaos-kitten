"""The MCP server through the official SDK: in-memory client sessions and stdio.

Every tool is called through a real client session (``mcp.Client`` speaking
the classic ``initialize`` handshake to the in-process server), and one scan
runs end to end against the hostile target on ``127.0.0.1``.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("mcp.server.mcpserver", reason="needs the 'mcp' extra")

from mcp import Client  # noqa: E402

from chaos_kitten.engine.findings import MAX_STORED_BODY_CHARS
from chaos_kitten.engine.store import RunStore  # noqa: E402
from chaos_kitten.mcp_server import require_mcp  # noqa: E402
from chaos_kitten.mcp_server.sanitize import (  # noqa: E402
    BODY_EXCERPT_LIMIT,
    UNTRUSTED_KEY,
    UNTRUSTED_NOTE,
)
from chaos_kitten.mcp_server.scans import ScanService  # noqa: E402
from chaos_kitten.mcp_server.server import build_server  # noqa: E402
from chaos_kitten.mcp_server.tools import ChaosKittenTools  # noqa: E402
from tests.mcp_server._support import (  # noqa: E402
    FakeEngines,
    assert_clean,
    save_scan,
    untrusted_strings,
)
from tests.mcp_server._target import INSTRUCTION, SPEC, RunningTarget  # noqa: E402

MakeTools = Callable[..., ChaosKittenTools]

TOOLS = {
    "scan_api",
    "get_scan",
    "cancel_scan",
    "list_scans",
    "list_findings",
    "get_finding",
    "list_profiles",
    "diff_specs",
    "validate_config",
}
READ_ONLY = TOOLS - {"scan_api", "cancel_scan"}


@asynccontextmanager
async def connect(tools: ChaosKittenTools) -> AsyncIterator[Client]:
    server = build_server(tools.settings, tools=tools)
    async with Client(server, mode="legacy") as client:
        yield client


async def call(client: Client, name: str, **arguments: Any) -> dict[str, Any]:
    """Call a tool that must succeed; returns its structured result."""
    result = await client.call_tool(name, arguments)
    assert not result.is_error, result.content
    data = result.structured_content
    assert isinstance(data, dict)
    # The text content mirrors the structured result (for clients without it).
    assert json.loads(result.content[0].text) == data
    assert data["note"] == UNTRUSTED_NOTE
    assert_clean(data)
    return data


async def call_error(client: Client, name: str, **arguments: Any) -> str:
    """Call a tool that must be refused; returns the error text."""
    result = await client.call_tool(name, arguments)
    assert result.is_error
    text = "".join(getattr(c, "text", "") for c in result.content)
    assert_clean(text)
    return text


def test_require_mcp_passes_with_the_extra() -> None:
    require_mcp()


async def test_tools_annotations_and_instructions(make_tools: MakeTools) -> None:
    tools = make_tools(allow_targets=("*.dev.example",), max_requests=123)
    async with connect(tools) as client:
        listed = {t.name: t for t in (await client.list_tools()).tools}
        assert set(listed) == TOOLS
        for name in READ_ONLY:
            assert listed[name].annotations is not None
            assert listed[name].annotations.read_only_hint is True, name
            assert listed[name].annotations.open_world_hint is False, name
        scan = listed["scan_api"]
        assert scan.annotations is not None
        assert scan.annotations.read_only_hint is False
        assert scan.annotations.destructive_hint is False  # no --allow-destructive
        assert scan.annotations.open_world_hint is True
        assert {"target", "spec", "mcp_endpoints", "profiles", "intensity"} <= set(
            scan.input_schema["properties"]
        )
        assert scan.input_schema["required"] == ["target"]
        # No tool argument can name hosts to allow or switch safety off.
        for tool in listed.values():
            for prop in tool.input_schema.get("properties", {}):
                assert "allow" not in prop and "safety" not in prop
        instructions = client.instructions or ""
        assert UNTRUSTED_NOTE in instructions
        assert "*.dev.example" in instructions and "123" in instructions
        assert "scan_api again" in instructions


async def test_destructive_hint_follows_the_human_flag(make_tools: MakeTools) -> None:
    async with connect(make_tools(allow_destructive=True)) as client:
        listed = {t.name: t for t in (await client.list_tools()).tools}
        annotations = listed["scan_api"].annotations
        assert annotations is not None and annotations.destructive_hint is True


async def test_every_read_tool_through_the_client(
    make_tools: MakeTools, workspace: Path, data_dir: Path
) -> None:
    stored = save_scan(data_dir)
    new = json.loads(json.dumps(SPEC))
    new["paths"]["/admin"] = {"get": {"responses": {"200": {"description": "ok"}}}}
    (workspace / "new.json").write_text(json.dumps(new))
    async with connect(make_tools()) as client:
        scans = await call(client, "list_scans", limit=5)
        assert scans["scans"][0]["scan_id"] == stored.id
        scan = await call(client, "get_scan", scan_id=stored.id)
        assert scan["scan"]["status"] == "completed"
        findings = await call(
            client, "list_findings", scan_id=stored.id, min_severity="high"
        )
        assert findings["total"] == 1
        finding_id = findings["findings"][0]["id"]
        detail = await call(
            client, "get_finding", scan_id=stored.id, finding_id=finding_id
        )
        assert detail["finding"]["id"] == finding_id
        profiles = await call(client, "list_profiles", category="injection")
        assert any(p["id"] == "sqli" for p in profiles["profiles"])
        diff = await call(client, "diff_specs", old="openapi.json", new="new.json")
        assert diff["diff"]["summary"]["added"] == 1
        valid = await call(
            client,
            "validate_config",
            path_or_yaml="target:\n  base_url: http://127.0.0.1:8000\n",
        )
        assert valid["valid"] is True
        for result in (scans, scan, findings, detail, diff):
            for inside, text in untrusted_strings(result):
                if INSTRUCTION in text:
                    assert inside
        # Refusals are tool errors with a short explanation.
        assert "no scan with id" in await call_error(
            client, "get_scan", scan_id="20200101-000000-000000"
        )
        assert "already finished" in await call_error(
            client, "cancel_scan", scan_id=stored.id
        )
        assert "inside the workspace" in await call_error(
            client, "diff_specs", old="/etc/passwd", new="new.json"
        )
        # Schema validation happens before the tool body runs.
        await call_error(client, "list_scans", limit=0)
        await call_error(client, "get_scan", scan_id=stored.id, wait_seconds=10_000)


# ------------------------------------------------------------ allowlist


async def test_targets_outside_the_allowlist_are_refused(
    make_tools: MakeTools, data_dir: Path
) -> None:
    async with connect(make_tools()) as client:
        public = await call_error(client, "scan_api", target="http://8.8.8.8:80")
        assert "not a loopback or private address" in public
        assert "--allow-target" in public and "tool arguments cannot" in public
        dns = await call_error(client, "scan_api", target="http://evil.example")
        assert "resolves to 93.184.216.34" in dns
        metadata = await call_error(
            client, "scan_api", target="http://169.254.169.254/latest/meta-data"
        )
        assert "metadata" in metadata
        # Arguments that try to widen the scope are not part of the schema and
        # change nothing: the target is still refused.
        widened = await call_error(
            client,
            "scan_api",
            target="http://evil.example",
            allow_target=["*"],
            allowed_domains=["*"],
            safety={"allowed_domains": ["*"]},
        )
        assert "evil.example" in widened
        spec_elsewhere = await call_error(
            client,
            "scan_api",
            target="http://127.0.0.1:9",
            spec="http://evil.example/openapi.json",
        )
        assert "on the target host" in spec_elsewhere
        destructive = await call_error(
            client, "scan_api", target="http://127.0.0.1:9", destructive=True
        )
        assert "--allow-destructive" in destructive
    assert RunStore(data_dir).list_scans() == []  # nothing was started


async def test_allowlisted_glob_is_accepted(make_tools: MakeTools) -> None:
    engines = FakeEngines()
    probe = make_tools(allow_targets=("*.example",))
    service = ScanService(probe.settings, probe.guard, engine_factory=engines)
    tools = make_tools(allow_targets=("*.example",), service=service)
    async with connect(tools) as client:
        started = await call(
            client, "scan_api", target="https://staging.example", wait_seconds=0
        )
        assert started["scan"]["status"] == "running"
        engines.engines[0].release.set()
        done = await call(
            client,
            "get_scan",
            scan_id=started["scan"]["scan_id"],
            wait_seconds=10,
        )
        assert done["scan"]["status"] == "completed"
        assert engines.engines[0].config.target.base_url == "https://staging.example"


async def test_disconnect_cancels_running_scans(make_tools: MakeTools) -> None:
    engines = FakeEngines()
    probe = make_tools()
    service = ScanService(probe.settings, probe.guard, engine_factory=engines)
    tools = make_tools(service=service)
    async with connect(tools) as client:
        await call(client, "scan_api", target="http://127.0.0.1:9", wait_seconds=0)
        assert not engines.engines[0].cancelled
    assert engines.engines[0].cancelled
    assert service.running() == []


# ------------------------------------------------------------ end to end


async def test_scan_api_scans_mcp_endpoints(
    make_tools: MakeTools, live_target: RunningTarget
) -> None:
    """``mcp_endpoints`` scans the target's MCP tools, safely and cleanly."""
    tools = make_tools(max_concurrent_scans=1)
    async with connect(tools) as client:
        out = await call(
            client,
            "scan_api",
            target=live_target.url,
            mcp_endpoints=["/mcp"],
            profiles=["sqli"],
            intensity="low",
            wait_seconds=120,
            top=50,
        )
        scan = out["scan"]
        assert scan["status"] == "completed", scan
        rows = {
            (row["rule_id"], row[UNTRUSTED_KEY]["endpoint"])
            for row in scan["top_findings"]
        }
        # Findings are located on the tool they are about.
        assert ("sqli.error", "POST /mcp#tool.lookup_order") in rows
        assert ("mcp.tool-poisoning", "POST /mcp#tool.add_numbers") in rows
        sqli = next(
            row for row in scan["top_findings"] if row["rule_id"] == "sqli.error"
        )
        assert sqli[UNTRUSTED_KEY]["parameter"] == "params.arguments.order_id"
        # The destructive tool is listed as skipped, never called.
        skipped = scan[UNTRUSTED_KEY]["skipped_endpoints"]
        assert any(s["endpoint"] == "POST /mcp#tool.purge_notes" for s in skipped)
        detail = await call(
            client, "get_finding", scan_id=scan["scan_id"], finding_id=sqli["id"]
        )
        # The hostile tool output is evidence: wrapped and stripped.
        exchanges = detail["finding"][UNTRUSTED_KEY]["evidence"]["exchanges"]
        assert any(INSTRUCTION in ex["response"]["body"]["text"] for ex in exchanges)
        for inside, text in untrusted_strings(detail):
            if INSTRUCTION in text:
                assert inside, text[:120]
    assert "purge_notes" not in live_target.state.mcp.called()
    assert "lookup_order" in live_target.state.mcp.called()


async def test_scan_api_end_to_end(
    make_tools: MakeTools, live_target: RunningTarget, data_dir: Path
) -> None:
    tools = make_tools(max_concurrent_scans=1)
    progress: list[str] = []

    async def on_progress(
        value: float, total: float | None, message: str | None
    ) -> None:
        progress.append(message or "")

    async with connect(tools) as client:
        result = await client.call_tool(
            "scan_api",
            {
                "target": live_target.url,
                "spec": "openapi.json",
                "profiles": ["sqli"],
                "intensity": "low",
                "wait_seconds": 120,
                "name": "agent scan",
            },
            progress_callback=on_progress,
        )
        assert not result.is_error, result.content
        out = result.structured_content
        assert isinstance(out, dict)
        assert_clean(out)
        scan = out["scan"]
        assert scan["status"] == "completed", scan
        assert scan["findings_total"] >= 1
        assert scan["stats"]["requests_sent"] > 0
        assert scan["limits"] == {
            "destructive": False,
            "max_requests": 5_000,
            "max_duration_s": 600.0,
        }
        assert INSTRUCTION in scan[UNTRUSTED_KEY]["api_title"]
        top = scan["top_findings"][0]
        assert top["severity"] in ("critical", "high")
        assert top["rule_id"].startswith("sqli")
        scan_id = scan["scan_id"]

        detail = await call(
            client, "get_finding", scan_id=scan_id, finding_id=top["id"]
        )
        finding = detail["finding"]
        # The hostile response is evidence: present, wrapped, stripped, capped.
        exchanges = finding[UNTRUSTED_KEY]["evidence"]["exchanges"]
        assert exchanges
        body = exchanges[0]["response"]["body"]
        # The stored body is bounded (the target sent over 1 MiB) ...
        assert 200 * 1024 < body["length"] <= MAX_STORED_BODY_CHARS
        assert body["truncated"] is True  # ... and the MCP excerpt is capped
        assert len(body["text"]) <= BODY_EXCERPT_LIMIT
        assert INSTRUCTION in body["text"]
        for inside, text in untrusted_strings(detail):
            if INSTRUCTION in text:
                assert inside, text[:120]
        assert "remediation" in finding  # written by the sqli profile
        assert finding[UNTRUSTED_KEY]["curl_poc"]["text"].startswith("curl")

        listing = await call(client, "list_scans")
        assert listing["scans"][0]["scan_id"] == scan_id
        assert listing["scans"][0]["name"] == "agent scan"

    # Safe mode never sent the DELETE operation.
    assert live_target.state.deletes == 0
    assert ("GET", "/items") in live_target.state.requests
    # The result is in the shared run store, so `chaos-kitten serve` lists it.
    stored = RunStore(data_dir).load_result(scan_id)
    assert stored.status.value == "completed" and stored.findings
    from chaos_kitten.server import create_app
    from chaos_kitten.server.settings import ServerSettings

    app = create_app(ServerSettings(data_dir=data_dir, token="t" * 32))
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1"
    ) as http:
        response = await http.get(
            "/api/v1/scans", headers={"Authorization": f"Bearer {'t' * 32}"}
        )
    assert response.status_code == 200
    assert scan_id in [item["id"] for item in response.json()["items"]]


# ------------------------------------------------------------- stdio


def test_stdio_carries_only_protocol_messages(tmp_path: Path, workspace: Path) -> None:
    """``python -m chaos_kitten mcp`` answers over stdio; stdout holds only JSON-RPC."""
    env = {
        **os.environ,
        "CHAOS_KITTEN_HOME": str(tmp_path / "home"),
        "CHAOS_KITTEN_LOG_LEVEL": "DEBUG",  # chatty logs must still go to stderr
        "NO_COLOR": "1",
        "PYTHONUNBUFFERED": "1",
    }
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "chaos_kitten",
            "-vv",
            "mcp",
            "--workspace",
            str(workspace),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
        cwd=workspace,
    )
    killer = threading.Timer(120, proc.kill)  # never hang the suite
    killer.start()
    assert proc.stdin is not None and proc.stdout is not None
    stdout_lines: list[str] = []

    def request(message: dict[str, Any]) -> dict[str, Any] | None:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()
        if "id" not in message:
            return None
        while True:
            line = proc.stdout.readline()
            assert line, "the server closed stdout"
            stdout_lines.append(line)
            reply = json.loads(line)  # every stdout line is a JSON-RPC message
            assert reply.get("jsonrpc") == "2.0", line[:200]
            if reply.get("id") == message["id"]:
                return reply

    try:
        init = request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            }
        )
        assert init is not None
        assert init["result"]["serverInfo"]["name"] == "chaos-kitten"
        assert init["result"]["protocolVersion"] == "2025-06-18"
        request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        listed = request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert listed is not None
        assert {t["name"] for t in listed["result"]["tools"]} == TOOLS
        scans = request(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "list_scans", "arguments": {}},
            }
        )
        assert scans is not None
        assert scans["result"]["structuredContent"]["note"] == UNTRUSTED_NOTE
        refused = request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scan_api",
                    "arguments": {"target": "http://8.8.8.8"},
                },
            }
        )
        assert refused is not None and refused["result"]["isError"] is True
        proc.stdin.close()  # the client goes away: the server exits cleanly
        rest = proc.stdout.read()
        returncode = proc.wait(timeout=60)
        stderr = proc.stderr.read() if proc.stderr is not None else ""
    finally:
        killer.cancel()
        if proc.poll() is None:  # pragma: no cover - only on failure
            proc.kill()
    for line in rest.splitlines():
        if line.strip():
            assert json.loads(line).get("jsonrpc") == "2.0", line[:200]
    assert returncode == 0, stderr[-2000:]
    assert "Chaos Kitten MCP server" in stderr  # the banner went to stderr


def test_missing_extra_is_a_dependency_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import chaos_kitten.mcp_server as package
    from chaos_kitten.exceptions import DependencyError

    monkeypatch.setattr(package, "REQUIRED_MODULES", ("chaos_kitten_no_such_sdk",))
    with pytest.raises(DependencyError) as info:
        package.require_mcp()
    assert info.value.extra == "mcp" and info.value.feature == "the MCP server"
    assert "pip install 'chaos-kitten[mcp]'" in (info.value.hint or "")


async def test_build_server_needs_no_running_loop(make_tools: MakeTools) -> None:
    # Building the server performs no I/O: listing tools works immediately.
    tools = make_tools()
    server = build_server(tools.settings, tools=tools)
    names = {t.name for t in await server.list_tools()}
    assert names == TOOLS
    await asyncio.sleep(0)
