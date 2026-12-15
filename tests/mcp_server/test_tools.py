"""The tool implementations without the MCP SDK: argument checks, limits, results."""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig, TargetConfig
from chaos_kitten.engine.store import RunStore
from chaos_kitten.exceptions import ConfigError
from chaos_kitten.mcp_server.sanitize import UNTRUSTED_KEY, UNTRUSTED_NOTE
from chaos_kitten.mcp_server.scans import ManagedScan, ScanService
from chaos_kitten.mcp_server.settings import McpServerSettings
from chaos_kitten.mcp_server.tools import ChaosKittenTools, ToolInputError
from chaos_kitten.models.scan import ScanEvent, ScanResult, ScanStatus
from tests.mcp_server._support import (
    FakeEngines,
    assert_clean,
    save_scan,
    untrusted_strings,
)
from tests.mcp_server._target import INSTRUCTION, SPEC

MakeTools = Callable[..., ChaosKittenTools]


def fake_tools(
    make_tools: MakeTools, engines: FakeEngines, **settings: Any
) -> ChaosKittenTools:
    probe = make_tools(**settings)
    service = ScanService(probe.settings, probe.guard, engine_factory=engines)
    return make_tools(service=service, **settings)


# ------------------------------------------------------------ settings


@pytest.mark.parametrize(
    "options",
    [
        {"max_requests": 0},
        {"max_duration": 0.5},
        {"max_concurrent_scans": 0},
        {"max_concurrent_scans": 99},
        {"default_wait": -1},
        {"watchdog_grace": -1},
    ],
)
def test_settings_reject_out_of_range_limits(options: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        McpServerSettings(**options)


def test_settings_reject_a_missing_workspace(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        McpServerSettings(workspace=tmp_path / "missing").resolved_workspace()
    with pytest.raises(ConfigError):
        McpServerSettings(allow_targets=("ftp://x",)).make_guard()


# ------------------------------------------------------- target and safety


async def test_public_target_is_refused(make_tools: MakeTools) -> None:
    tools = make_tools()
    for target in ("http://8.8.8.8", "http://evil.example", "https://mixed.example"):
        with pytest.raises(ToolInputError, match="target refused"):
            await tools.build_scan_config(target=target)


async def test_allowlisted_glob_is_accepted(make_tools: MakeTools) -> None:
    tools = make_tools(allow_targets=("*.example",))
    config = await tools.build_scan_config(target="http://staging.example/api")
    assert config.target.base_url == "http://staging.example/api"
    with pytest.raises(ToolInputError, match="metadata"):
        await tools.build_scan_config(target="http://meta.example")


async def test_tool_arguments_cannot_widen_the_limits(
    make_tools: MakeTools, workspace: Path
) -> None:
    risky_defaults = {
        "safety": {
            "allowed_domains": ["*"],
            "destructive_mode": True,
            "dry_run": True,
            "max_requests": 10_000_000,
        },
        "executor": {"proxy": "http://10.9.9.9:8080", "rate_limit": 50},
        "llm": {"provider": "anthropic"},
    }
    tools = make_tools(scan_defaults=risky_defaults, max_requests=100, max_duration=30)
    config = await tools.build_scan_config(
        target="http://127.0.0.1:9", max_requests=10**9
    )
    assert config.safety.allowed_domains == []
    assert config.safety.destructive_mode is False
    assert config.safety.dry_run is False
    assert config.safety.max_requests == 100
    assert config.safety.max_duration == 30
    assert config.executor.proxy is None
    assert config.executor.rate_limit == 50  # non-safety defaults still apply
    assert config.llm.provider == "none"
    smaller = await tools.build_scan_config(target="http://127.0.0.1:9", max_requests=5)
    assert smaller.safety.max_requests == 5


async def test_destructive_needs_the_human_flag(make_tools: MakeTools) -> None:
    with pytest.raises(ToolInputError, match="destructive mode is disabled") as info:
        await make_tools().build_scan_config(
            target="http://127.0.0.1:9", destructive=True
        )
    assert "--allow-destructive" in (info.value.hint or "")
    allowed = make_tools(allow_destructive=True)
    on = await allowed.build_scan_config(target="http://127.0.0.1:9", destructive=True)
    assert on.safety.destructive_mode is True
    off = await allowed.build_scan_config(target="http://127.0.0.1:9")
    assert off.safety.destructive_mode is False  # the agent must still ask


# ----------------------------------------------------------------- spec


async def test_spec_paths_are_confined_to_the_workspace(
    make_tools: MakeTools, workspace: Path, tmp_path: Path
) -> None:
    tools = make_tools()
    config = await tools.build_scan_config(
        target="http://127.0.0.1:9", spec="openapi.json"
    )
    assert config.target.spec == str(workspace / "openapi.json")
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps(SPEC))
    (workspace / "link.json").symlink_to(outside)
    (workspace / ".secrets").mkdir()
    (workspace / ".secrets" / "spec.json").write_text("{}")
    (workspace / "notes.txt").write_text("hello")
    (workspace / "big.json").write_bytes(b" " * 11 * 1024 * 1024)
    cases = {
        str(outside): "inside the workspace",
        "../outside.json": "inside the workspace",
        "link.json": "inside the workspace",
        ".secrets/spec.json": "hidden",
        "notes.txt": "extensions",
        "missing.json": "not found",
        "big.json": "larger than",
        "   ": "invalid",
        "a\x00b.json": "invalid",
    }
    for spec, message in cases.items():
        with pytest.raises(ToolInputError, match=message):
            await tools.build_scan_config(target="http://127.0.0.1:9", spec=spec)


async def test_spec_urls_must_be_on_the_target(make_tools: MakeTools) -> None:
    tools = make_tools()
    ok = await tools.build_scan_config(
        target="http://127.0.0.1:9", spec="http://127.0.0.1:9/openapi.json"
    )
    assert ok.target.spec == "http://127.0.0.1:9/openapi.json"
    with pytest.raises(ToolInputError, match="on the target host"):
        await tools.build_scan_config(
            target="http://127.0.0.1:9", spec="http://evil.example/openapi.json"
        )


# --------------------------------------------------------- other arguments


async def test_mcp_endpoints(make_tools: MakeTools) -> None:
    tools = make_tools()
    if "mcp_endpoints" not in TargetConfig.model_fields:
        with pytest.raises(ToolInputError, match="cannot scan MCP endpoints"):
            await tools.build_scan_config(
                target="http://127.0.0.1:9", mcp_endpoints=["/mcp"]
            )
        return
    config = await tools.build_scan_config(
        target="http://127.0.0.1:9",
        mcp_endpoints=["/mcp", "http://127.0.0.1:9/mcp-secure"],
    )
    assert list(config.target.mcp_endpoints) == [
        "/mcp",
        "http://127.0.0.1:9/mcp-secure",
    ]
    for bad in (["http://evil.example/mcp"], ["mcp"], [""], ["/m"] * 21):
        with pytest.raises(ToolInputError):
            await tools.build_scan_config(
                target="http://127.0.0.1:9", mcp_endpoints=bad
            )


async def test_identities(make_tools: MakeTools) -> None:
    defaults = {
        "auth": {"identities": {"default": {"type": "bearer", "token": "human"}}}
    }
    tools = make_tools(scan_defaults=defaults)
    config = await tools.build_scan_config(
        target="http://127.0.0.1:9",
        identities={"user_b": {"type": "bearer", "token": "agent-test-token"}},
    )
    assert set(config.auth.identities) == {"default", "user_b"}
    replaced = await tools.build_scan_config(
        target="http://127.0.0.1:9",
        identities={"default": {"type": "basic", "username": "u", "password": "p"}},
    )
    assert replaced.auth.identities["default"].type == "basic"
    bad: list[tuple[dict[str, Any], str]] = [
        ({"bad name!": {"type": "none"}}, "identity names"),
        ({f"u{i}": {"type": "none"} for i in range(5)}, "too many identities"),
        ({"default": "token"}, "must be an object"),
        ({"default": {"type": "bearer"}}, "invalid identity"),
        (
            {
                "default": {
                    "type": "oauth2_client_credentials",
                    "token_url": "https://evil.example/token",
                    "client_id": "x",
                    "client_secret": "y",
                }
            },
            "token_url refused",
        ),
    ]
    for identities, message in bad:
        with pytest.raises(ToolInputError, match=message):
            await tools.build_scan_config(
                target="http://127.0.0.1:9", identities=identities
            )


async def test_profiles_endpoints_and_graphql(make_tools: MakeTools) -> None:
    tools = make_tools()
    config = await tools.build_scan_config(
        target="http://127.0.0.1:9",
        profiles=["sqli", "injection"],
        exclude_profiles=["xxe"],
        endpoints=["GET /items", "/users/*"],
        graphql_endpoint="/graphql",
        intensity="low",
    )
    assert config.scan.profiles == ["sqli", "injection"]
    assert config.scan.exclude_profiles == ["xxe"]
    assert config.scan.include_endpoints == ["GET /items", "/users/*"]
    assert config.target.graphql_endpoint == "/graphql"
    assert config.scan.intensity == "low"
    assert config.scan.interactive is False
    with pytest.raises(ToolInputError, match="unknown profiles"):
        await tools.build_scan_config(target="http://127.0.0.1:9", profiles=["nope"])
    with pytest.raises(ToolInputError, match="graphql_endpoint"):
        await tools.build_scan_config(
            target="http://127.0.0.1:9", graphql_endpoint="http://evil.example/graphql"
        )
    with pytest.raises(ToolInputError, match="endpoint patterns"):
        await tools.build_scan_config(
            target="http://127.0.0.1:9", endpoints=["/x"] * 51
        )


# -------------------------------------------------------- scans (fake engine)


async def test_scan_lifecycle_with_progress(make_tools: MakeTools) -> None:
    engines = FakeEngines()
    tools = fake_tools(make_tools, engines)
    progress: list[str | None] = []

    async def report(value: float, total: float | None, message: str | None) -> None:
        progress.append(message)

    started = await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)
    assert started["note"] == UNTRUSTED_NOTE
    scan = started["scan"]
    assert scan["status"] == "running"
    assert scan["progress"]["phase"] == "active"
    assert scan["progress"]["requests_sent"] == 7
    assert "get_scan" in started["next_steps"][0]
    scan_id = scan["scan_id"]
    waiting = asyncio.create_task(
        tools.get_scan(scan_id, wait_seconds=30, progress=report)
    )
    await asyncio.sleep(0.05)
    engines.engines[0].release.set()
    done = await waiting
    assert done["scan"]["status"] == "completed"
    assert done["scan"]["findings_total"] == 1
    assert done["scan"]["limits"]["destructive"] is False
    assert_clean(done)
    assert any("dashboard" in step for step in done["next_steps"])


async def test_concurrent_scans_are_capped(make_tools: MakeTools) -> None:
    engines = FakeEngines()
    tools = fake_tools(make_tools, engines, max_concurrent_scans=1)
    first = await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)
    with pytest.raises(ToolInputError, match="1 scan\\(s\\) already running"):
        await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)
    cancelled = await tools.cancel_scan(first["scan"]["scan_id"])
    assert cancelled["scan"]["status"] == "cancelled"
    assert cancelled["scan"]["stopped_by"] == "cancel"
    second = await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)
    assert second["scan"]["status"] == "running"
    await tools.service.shutdown(timeout=5)
    assert engines.engines[1].cancelled
    with pytest.raises(ToolInputError, match="shutting down"):
        await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)


async def test_watchdog_cancels_a_scan_past_its_time_limit(
    make_tools: MakeTools,
) -> None:
    engines = FakeEngines()
    tools = fake_tools(make_tools, engines, max_duration=1.0, watchdog_grace=0.0)
    start = time.monotonic()
    out = await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=10)
    assert time.monotonic() - start < 5
    assert out["scan"]["status"] == "cancelled"
    assert out["scan"]["stopped_by"] == "time limit"


async def test_kill_switch_for_a_scan_that_ignores_cancel(
    make_tools: MakeTools,
) -> None:
    engines = FakeEngines(stubborn=True)
    tools = fake_tools(make_tools, engines)
    started = await tools.scan_api(target="http://127.0.0.1:9", wait_seconds=0)
    managed = tools.service.get(started["scan"]["scan_id"])
    assert isinstance(managed, ManagedScan)
    managed.engine.cancel()  # ignored by the stubborn engine
    await asyncio.sleep(0.05)
    assert not managed.finished
    ScanService._kill(managed)  # what the watchdog does after the grace period
    assert await tools.service.wait(managed, 5)
    assert managed.result is not None  # saved in the engine's finally block


async def test_cancel_scan_errors(make_tools: MakeTools, data_dir: Path) -> None:
    tools = make_tools()
    with pytest.raises(ToolInputError, match="invalid scan id"):
        await tools.cancel_scan("../etc")
    stored = save_scan(data_dir)
    with pytest.raises(ToolInputError, match="already finished"):
        await tools.cancel_scan(stored.id)
    # A scan owned by another live process (the CLI or the dashboard).
    running = ScanResult(
        id="20261215-111111-aaaaaa",
        status=ScanStatus.RUNNING,
        target="http://127.0.0.1:8000",
    )
    config = ChaosKittenConfig.model_validate({"target": {"base_url": running.target}})
    RunStore(data_dir).create(running.id, config, result=running)
    with pytest.raises(ToolInputError, match="another process"):
        await tools.cancel_scan(running.id)


# --------------------------------------------------------- stored results


async def test_reading_stored_scans(make_tools: MakeTools, data_dir: Path) -> None:
    stored = save_scan(data_dir)
    tools = make_tools()
    listing = await tools.list_scans()
    assert listing["total"] == 1 and listing["scans"][0]["scan_id"] == stored.id
    assert (await tools.list_scans(status="failed"))["total"] == 0
    with pytest.raises(ToolInputError, match="unknown status"):
        await tools.list_scans(status="bogus")
    scan = await tools.get_scan(stored.id, top=2)
    assert scan["scan"]["status"] == "completed"
    assert len(scan["scan"]["top_findings"]) == 2
    page = await tools.list_findings(stored.id, min_severity="medium", limit=1)
    assert page["total"] == 2 and len(page["findings"]) == 1
    assert page["next_offset"] == 1
    assert page["findings"][0]["severity"] == "critical"
    rest = await tools.list_findings(stored.id, min_severity="medium", offset=1)
    assert rest["next_offset"] is None
    firm = await tools.list_findings(stored.id, min_confidence="certain")
    assert firm["total"] == 0
    with pytest.raises(ToolInputError):
        await tools.list_findings(stored.id, min_severity="bogus")
    finding_id = page["findings"][0]["id"]
    detail = await tools.get_finding(stored.id, finding_id)
    assert detail["finding"]["id"] == finding_id
    for result in (listing, scan, page, detail):
        assert result["note"] == UNTRUSTED_NOTE
        assert_clean(result)
        for inside, text in untrusted_strings(result):
            if INSTRUCTION in text:
                assert inside
    with pytest.raises(ToolInputError, match="has no finding"):
        await tools.get_finding(stored.id, "f" * 16)
    with pytest.raises(ToolInputError, match="invalid finding id"):
        await tools.get_finding(stored.id, "x" * 500)
    with pytest.raises(ToolInputError, match="no scan with id"):
        await tools.get_scan("20200101-000000-000000")
    with pytest.raises(ToolInputError, match="invalid scan id"):
        await tools.get_scan("../../etc/passwd")


async def test_list_profiles(make_tools: MakeTools) -> None:
    tools = make_tools()
    everything = await tools.list_profiles()
    ids = {p["id"] for p in everything["profiles"]}
    assert {"sqli", "race", "fuzz"} <= ids
    injection = await tools.list_profiles(category="injection")
    assert injection["profiles"] and all(
        p["category"] == "injection" for p in injection["profiles"]
    )
    enabled = await tools.list_profiles(include_disabled=False)
    assert all(p["default_enabled"] for p in enabled["profiles"])
    assert "injection" in everything["categories"]


async def test_diff_specs(make_tools: MakeTools, workspace: Path) -> None:
    new = json.loads(json.dumps(SPEC))
    new["paths"]["/admin"] = {"get": {"responses": {"200": {"description": "ok"}}}}
    (workspace / "new.json").write_text(json.dumps(new))
    (workspace / "broken.json").write_text("{not json")
    tools = make_tools()
    out = await tools.diff_specs("openapi.json", "new.json")
    assert out["ok"] is True and out["diff"]["summary"]["added"] == 1
    assert out["old"] == "openapi.json"
    assert_clean(out)
    broken = await tools.diff_specs("openapi.json", "broken.json")
    assert broken["ok"] is False and UNTRUSTED_KEY in broken
    outside = workspace.parent / "outside.json"
    outside.write_text(json.dumps(SPEC))
    for path in (str(outside), str(workspace.parent / "missing.json")):
        # Same answer whether or not the outside file exists.
        with pytest.raises(ToolInputError, match="inside the workspace"):
            await tools.diff_specs(path, "new.json")


# -------------------------------------------------------- validate_config


async def test_validate_config_inline(make_tools: MakeTools) -> None:
    tools = make_tools()
    ok = await tools.validate_config(
        "target:\n  base_url: http://127.0.0.1:8000\n  spec: openapi.json\n"
        "scan:\n  intensity: low\n"
    )
    assert ok["valid"] is True and ok["source"] == "inline"
    assert ok["summary"]["mcp_scan_target"]["allowed"] is True
    public = await tools.validate_config("target:\n  base_url: https://8.8.8.8\n")
    assert public["valid"] is True
    assert public["summary"]["mcp_scan_target"]["allowed"] is False
    bad = await tools.validate_config(
        "target:\n  base_url: ftp://x\nscan: {intensity: max}\n"
    )
    assert bad["valid"] is False
    fields = {e["field"] for e in bad["errors"]}
    assert "target.base_url" in fields and "scan.intensity" in fields
    not_yaml = await tools.validate_config("target: [unclosed\n")
    assert not_yaml["valid"] is False and not_yaml["errors"][0]["field"] == "(yaml)"
    listing = await tools.validate_config("- a\n- b\n")
    assert listing["valid"] is False


async def test_validate_config_never_reads_the_environment(
    make_tools: MakeTools, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CK_TEST_SECRET", "super-secret-value")
    monkeypatch.delenv("CK_TEST_UNSET", raising=False)
    tools = make_tools()
    out = await tools.validate_config(
        "target:\n  base_url: ${CK_TEST_UNSET}\n"
        "auth:\n  identities:\n    default:\n      type: bearer\n"
        "      token: ${CK_TEST_SECRET}\n"
        "scan:\n  intensity: ${CK_TEST_INTENSITY:-low}\n"
    )
    assert "super-secret-value" not in json.dumps(out)
    assert out["valid"] is True
    assert {u["field"] for u in out["unchecked"]} == {"target.base_url"}
    env = {e["name"]: e["set"] for e in out["env_vars"]}
    assert env == {
        "CK_TEST_SECRET": True,
        "CK_TEST_UNSET": False,
        "CK_TEST_INTENSITY": False,
    }


async def test_validate_config_hostile_yaml(make_tools: MakeTools) -> None:
    tools = make_tools()
    bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\n"
    for level in "bcdefghi":
        prev = chr(ord(level) - 1)
        bomb += f"{level}: &{level} [{','.join(['*' + prev] * 10)}]\n"
    start = time.monotonic()
    out = await tools.validate_config(bomb)
    assert time.monotonic() - start < 5
    assert out["valid"] is False and "alias" in out["errors"][0]["message"]
    for deep in (
        "a: " + "[" * 100_000 + "]" * 100_000 + "\n",
        "a:\n"
        + "".join("  " * i + f"k{i}:\n" for i in range(1, 400))
        + "  " * 400
        + "v: 1\n",
    ):
        out = await tools.validate_config(deep)
        assert out["valid"] is False
    with pytest.raises(ToolInputError, match="larger than 1 MiB"):
        await tools.validate_config("a: " + "x" * (1024 * 1024 + 1) + "\n")


async def test_validate_config_files(make_tools: MakeTools, workspace: Path) -> None:
    (workspace / "chaos-kitten.yaml").write_text(
        "target:\n  base_url: http://127.0.0.1:1\n"
    )
    (workspace / ".env").write_text("TOKEN=abc\n")
    (workspace / "creds.ini").write_text("[x]\ny=1\n")
    tools = make_tools()
    ok = await tools.validate_config("chaos-kitten.yaml")
    assert ok["valid"] is True and ok["source"] == "chaos-kitten.yaml"
    with pytest.raises(ToolInputError, match="hidden"):
        await tools.validate_config(".env")
    with pytest.raises(ToolInputError, match="extensions"):
        await tools.validate_config("creds.ini")
    with pytest.raises(ToolInputError, match="pass a file path"):
        await tools.validate_config("   ")


def test_progress_events_are_folded() -> None:
    from chaos_kitten.mcp_server.scans import RunProgress

    progress = RunProgress()
    for event_type, data in (
        ("phase.started", {"phase": "baseline"}),
        ("phase.progress", {"done": 3, "total": 9, "requests": 12}),
        ("phase.progress", {"done": True, "total": "x", "requests": -4}),
        ("finding", {}),
        ("scan.finished", {}),
    ):
        progress.update(ScanEvent(scan_id="s", seq=1, type=event_type, data=data))
    assert progress.as_dict() == {
        "phase": "finished",
        "phase_done": 3,
        "phase_total": 9,
        "requests_sent": 0,
        "findings_so_far": 1,
    }
    assert "finding" in progress.message()


def test_environment_is_not_mutated() -> None:
    # Guard against a tool that would export settings through os.environ.
    assert "CHAOS_KITTEN_MCP" not in os.environ
