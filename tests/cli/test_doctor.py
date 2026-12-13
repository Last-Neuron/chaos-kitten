"""``chaos-kitten doctor``: report shape, exit codes, network switches."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli import net
from chaos_kitten.cli.commands import doctor as doctor_module

Cli = Callable[..., Result]


@pytest.fixture()
def probes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    def probe(url: str, **_: Any) -> net.ProbeResult:
        seen.append(url)
        if "unreachable" in url:
            return net.ProbeResult(False, url, error="connection failed (refused)")
        return net.ProbeResult(True, url, status=200, elapsed_ms=3.0)

    monkeypatch.setattr(net, "PROBE", probe)
    return seen


def _checks(result: Result) -> dict[str, dict[str, str]]:
    data = json.loads(result.stdout)
    return {f"{c['group']}:{c['name']}": c for c in data["checks"]}


def test_doctor_json_ok(cli: Cli, probes: list[str], home: Path) -> None:
    result = cli("doctor", "--json")
    assert result.exit_code == 0, result.stdout
    data = json.loads(result.stdout)
    assert data["ok"] is True and data["exit_code"] == 0
    checks = _checks(result)
    assert checks["install:python"]["status"] == "ok"
    assert checks["core:httpx"]["status"] == "ok"
    assert checks["core:built-in profiles"]["status"] == "ok"
    assert {"extras:ai", "extras:mfa", "extras:pdf", "extras:demo"} <= set(checks)
    assert checks["features:data directory"]["status"] == "ok"
    assert str(home.resolve()) in checks["features:data directory"]["detail"]
    assert checks["features:llm assistant"]["status"] in ("info", "ok")
    assert "network:demo lab" in checks
    assert probes == ["http://127.0.0.1:5000/api/health"]


def test_doctor_no_network(cli: Cli, probes: list[str]) -> None:
    result = cli("doctor", "--no-network", "--json", "--target", "https://example.com")
    assert result.exit_code == 0
    assert probes == []
    assert _checks(result)["network:reachability"]["status"] == "skip"


def test_doctor_target(cli: Cli, probes: list[str]) -> None:
    ok = _checks(cli("doctor", "--json", "--target", "https://api.example.com"))
    assert ok["network:target"]["status"] == "ok"
    bad = cli("doctor", "--json", "--target", "https://unreachable.example.com")
    assert bad.exit_code == 0  # reachability never fails doctor
    assert _checks(bad)["network:target"]["status"] == "warn"


def test_missing_extra_is_information(
    cli: Cli, probes: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = doctor_module.import_version

    def fake(distribution: str, module: str) -> str:
        if module == "flask":
            raise ImportError("No module named 'flask'")
        return real(distribution, module)

    monkeypatch.setattr(doctor_module, "IMPORT_VERSION", fake)
    result = cli("doctor", "--json", "--no-network")
    assert result.exit_code == 0
    demo = _checks(result)["extras:demo"]
    assert demo["status"] == "info" and "chaos-kitten[demo]" in demo["detail"]


def test_broken_core_dependency_exits_2(
    cli: Cli, probes: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    real = doctor_module.import_version

    def fake(distribution: str, module: str) -> str:
        if module == "jinja2":
            raise ImportError("No module named 'jinja2'")
        return real(distribution, module)

    monkeypatch.setattr(doctor_module, "IMPORT_VERSION", fake)
    result = cli("doctor", "--no-network")
    assert result.exit_code == 2
    assert "FAIL" in result.stdout and "jinja2" in result.stdout
    assert json.loads(cli("doctor", "--json", "--no-network").stdout)["ok"] is False


def test_unwritable_data_dir_is_a_warning(
    cli: Cli, probes: list[str], tmp_path: Path
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    result = cli("doctor", "--json", "--no-network", "--data-dir", str(blocker / "sub"))
    assert result.exit_code == 0
    assert _checks(result)["features:data directory"]["status"] == "warn"


def test_doctor_table(cli: Cli, probes: list[str]) -> None:
    result = cli("doctor", "--no-network")
    assert result.exit_code == 0
    assert "All core checks passed" in result.stdout


def test_probe_with_mock_transport() -> None:
    import httpx

    transport = httpx.MockTransport(lambda request: httpx.Response(503))
    result = net.probe("http://api.test/health", transport=transport)
    assert result.ok and result.status == 503 and "HTTP 503" in result.describe()

    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    failed = net.probe("http://api.test/health", transport=httpx.MockTransport(refuse))
    assert not failed.ok and "connection failed" in failed.describe()

    def slow(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    timed_out = net.probe(
        "http://api.test/health", timeout=0.5, transport=httpx.MockTransport(slow)
    )
    assert not timed_out.ok and "timed out" in timed_out.describe()
    assert not net.probe("not a url").ok
