"""``chaos-kitten diff``: table, JSON, the security gate, URL specs and ``--scan``."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import Result

from chaos_kitten.cli import net
from chaos_kitten.cli.commands.diff import combine_exit_codes, exact_pattern
from chaos_kitten.exceptions import SpecError
from chaos_kitten.planning.planner import matches_endpoint_pattern
from tests.cli._support import SPEC, TARGET, make_result, write_spec

Cli = Callable[..., Result]


def _new_spec() -> dict[str, Any]:
    spec = copy.deepcopy(SPEC)
    spec["paths"]["/users/{id}"]["get"]["security"] = []  # auth removed
    spec["paths"]["/users/{id}"]["get"]["parameters"][0]["name"] = (
        "userId"  # renamed: same endpoint
    )
    spec["paths"]["/users/{userId}"] = spec["paths"].pop("/users/{id}")
    spec["paths"]["/orders"] = {
        "post": {"responses": {"201": {"description": "created"}}}
    }
    return spec


@pytest.fixture()
def specs() -> tuple[Path, Path]:
    return write_spec(Path("old.json")), write_spec(Path("new.json"), _new_spec())


def test_diff_table(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, new = specs
    result = cli("diff", str(old), str(new))
    assert result.exit_code == 0
    out = result.stdout
    assert "auth_removed" in out and "CRITICAL" in out
    assert "POST /orders" in out
    assert "1 added, 0 removed, 1 changed" in out
    assert "security regression(s)" in out


def test_diff_gate(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, new = specs
    assert cli("diff", str(old), str(new), "--fail-on-breaking-security").exit_code == 1
    assert cli("diff", str(old), str(old), "--fail-on-breaking-security").exit_code == 0


def test_diff_identical(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, _ = specs
    result = cli("diff", str(old), str(old))
    assert result.exit_code == 0
    assert "No differences" in result.stdout


def test_diff_json(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, new = specs
    result = cli("diff", str(old), str(new), "--json")
    assert result.exit_code == 0
    data = json.loads(result.stdout)
    assert data["summary"]["security_regressions"] >= 1
    assert data["summary"]["max_severity"] == "critical"
    assert data["added"] == ["POST /orders"]
    first = data["changes"][0]
    assert first["severity"] == "critical" and first["security_regression"] is True
    assert set(data["delta_endpoints"]) == {"POST /orders", "GET /users/{userId}"}


def test_diff_bad_spec(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, _ = specs
    assert cli("diff", str(old), "missing.yaml").exit_code == 2
    Path("garbage.yaml").write_text("just: [a, list", encoding="utf-8")
    assert cli("diff", str(old), "garbage.yaml").exit_code == 2


def test_diff_from_url(
    cli: Cli, specs: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = specs
    body = new.read_text(encoding="utf-8")
    requested: list[str] = []

    async def fake_fetch(url: str, **_: Any) -> str:
        requested.append(url)
        return body

    monkeypatch.setattr(net, "fetch_text", fake_fetch)
    result = cli("diff", str(old), "https://specs.example.com/openapi.json", "--json")
    assert result.exit_code == 0, result.stderr
    assert requested == ["https://specs.example.com/openapi.json"]
    assert json.loads(result.stdout)["summary"]["added"] == 1


# ------------------------------------------------------------------ --scan


def test_diff_scan_only_scans_the_delta(
    cli: Cli, specs: tuple[Path, Path], fake_engine: Callable[..., Any]
) -> None:
    old, new = specs
    recorder = fake_engine(make_result())
    result = cli(
        "diff", str(old), str(new), "--scan", "-t", TARGET, "--no-llm", "--quiet"
    )
    assert result.exit_code == 0, result.stderr
    config = recorder.config
    assert config.target.spec == str(new)
    assert sorted(config.scan.include_endpoints) == [
        "GET /users/{userId}",
        "POST /orders",
    ]
    assert "Scanning 2 new or changed endpoint(s)" in result.stderr


def test_diff_scan_with_config_and_gate(
    cli: Cli, specs: tuple[Path, Path], fake_engine: Callable[..., Any]
) -> None:
    old, new = specs
    Path("chaos-kitten.yaml").write_text(
        f"version: 1\ntarget:\n  base_url: {TARGET}\n  spec: ./ignored.yaml\nllm: {{provider: none}}\n",
        encoding="utf-8",
    )
    recorder = fake_engine(make_result())
    result = cli(
        "diff",
        str(old),
        str(new),
        "--scan",
        "-c",
        "chaos-kitten.yaml",
        "--fail-on-breaking-security",
        "-q",
    )
    assert result.exit_code == 1  # the scan passed, the diff gate did not
    assert recorder.config.target.spec == str(new)


def test_diff_scan_json(
    cli: Cli, specs: tuple[Path, Path], fake_engine: Callable[..., Any]
) -> None:
    old, new = specs
    fake_engine(make_result())
    result = cli(
        "diff", str(old), str(new), "--scan", "-t", TARGET, "--no-llm", "--json", "-q"
    )
    assert result.exit_code == 0
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["diff"]["summary"]["added"] == 1
    assert data["scan"]["status"] == "completed"


def test_diff_scan_nothing_changed(
    cli: Cli, specs: tuple[Path, Path], fake_engine: Callable[..., Any]
) -> None:
    old, _ = specs
    recorder = fake_engine(make_result())
    result = cli("diff", str(old), str(old), "--scan", "-t", TARGET, "--no-llm")
    assert result.exit_code == 0
    assert "nothing to scan" in result.stdout
    assert recorder.configs == []


def test_diff_scan_needs_a_target(cli: Cli, specs: tuple[Path, Path]) -> None:
    old, new = specs
    result = cli("diff", str(old), str(new), "--scan")
    assert result.exit_code == 2
    assert "No target configured" in result.stderr


# ------------------------------------------------------------------ units


def test_exact_pattern_matches_only_that_endpoint() -> None:
    from chaos_kitten.models.surface import Endpoint

    weird = Endpoint(method="GET", path="/files/[id]*?")
    other = Endpoint(method="GET", path="/files/[id]xyz")
    pattern = exact_pattern(weird.key)
    assert matches_endpoint_pattern(weird, pattern)
    assert not matches_endpoint_pattern(other, pattern)


def test_combine_exit_codes() -> None:
    assert combine_exit_codes(0, 0) == 0
    assert combine_exit_codes(0, 1) == 1
    assert combine_exit_codes(1, 0) == 1
    assert combine_exit_codes(3, 1) == 3
    assert combine_exit_codes(2, 0) == 2
    assert combine_exit_codes(130, 1) == 130


async def test_fetch_text_limits_size_and_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/big":
            return httpx.Response(200, content=b"x" * 2048)
        if request.url.path == "/missing":
            return httpx.Response(404)
        return httpx.Response(
            200,
            text="openapi: 3.0.3",
            headers={"Content-Type": "text/yaml; charset=bogus"},
        )

    transport = httpx.MockTransport(handler)
    assert (
        await net.fetch_text("https://s.test/ok", transport=transport)
        == "openapi: 3.0.3"
    )
    with pytest.raises(SpecError, match="larger than"):
        await net.fetch_text("https://s.test/big", transport=transport, max_bytes=1024)
    with pytest.raises(SpecError, match="HTTP 404"):
        await net.fetch_text("https://s.test/missing", transport=transport)

    def failing(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    with pytest.raises(SpecError, match="could not download"):
        await net.fetch_text("https://s.test/x", transport=httpx.MockTransport(failing))
