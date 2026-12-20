"""``chaos-kitten scan`` with ``user:password@`` URLs: used, never written or shown.

The real engine runs against an in-process fake target that requires the
credentials and reflects them in an error page. No report format, history
file or console output may contain the passwords or the Basic tokens. The
passwords are placeholders, not real secrets.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from typer.testing import Result

from chaos_kitten.cli import net
from chaos_kitten.cli import runner as runner_module
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine import ScanEngine
from chaos_kitten.http import HttpExecutor
from tests.cli._support import SPEC

TARGET_PASSWORD = "PLACEHOLDER-TARGET-PASS"
SPEC_PASSWORD = "PLACEHOLDER-SPEC-PASS"


def token(user: str, password: str) -> str:
    return base64.b64encode(f"{user}:{password}".encode()).decode()


ALICE = token("alice", TARGET_PASSWORD)
BOB = token("bob", SPEC_PASSWORD)
FORBIDDEN = (TARGET_PASSWORD, SPEC_PASSWORD, ALICE, BOB)


def guarded_target(seen: list[tuple[str, str | None]]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        sent = request.headers.get("authorization")
        seen.append((request.url.host, sent))
        if request.url.host == "specs.test":
            if sent != f"Basic {BOB}":
                return httpx.Response(401, text="spec needs Bob")
            return httpx.Response(200, json=SPEC)
        if sent != f"Basic {ALICE}":
            return httpx.Response(401, json={"error": "unauthorized"})
        if request.url.path == "/search" and "'" in request.url.params.get("q", ""):
            return httpx.Response(
                500,
                text=(
                    'sqlite3.OperationalError: unrecognized token: "\'" '
                    f"(you sent {sent} and {TARGET_PASSWORD})"
                ),
            )
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handle)


@pytest.fixture()
def real_engine(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, str | None]]:
    seen: list[tuple[str, str | None]] = []
    transport = guarded_target(seen)

    def executor(config: ChaosKittenConfig, **kwargs: Any) -> HttpExecutor:
        return HttpExecutor(config, transport=transport, **kwargs)

    def factory(config: ChaosKittenConfig, **kwargs: Any) -> ScanEngine:
        return ScanEngine(config, executor_factory=executor, **kwargs)

    monkeypatch.setattr(runner_module, "ENGINE_FACTORY", factory)
    return seen


def test_cli_reports_never_contain_url_credentials(
    cli: Callable[..., Result],
    real_engine: list[tuple[str, str | None]],
    tmp_path: Path,
    home: Path,
) -> None:
    out = tmp_path / "reports"
    config = tmp_path / "chaos-kitten.yaml"
    config.write_text(
        "version: 1\n"
        "safety:\n  allowed_domains: [api.test, specs.test]\n"
        "executor:\n  rate_limit: 1000\n  retry: {max_retries: 0}\n",
        encoding="utf-8",
    )
    result = cli(
        "scan",
        "--config",
        str(config),
        "--target",
        f"http://alice:{TARGET_PASSWORD}@api.test",
        "--spec",
        f"http://bob:{SPEC_PASSWORD}@specs.test/openapi.json",
        "--profile",
        "sqli",
        "--intensity",
        "low",
        "--no-llm",
        "--format",
        "html,json,sarif,markdown,junit",
        "--output",
        str(out),
        "--json-output",
    )
    assert result.exit_code == 0, result.stderr
    # Each credential went to its own origin only.
    assert ("specs.test", f"Basic {BOB}") in real_engine
    assert {sent for host, sent in real_engine if host == "api.test"} == {
        f"Basic {ALICE}"
    }

    summary = json.loads(result.stdout)
    assert summary["target"] == "http://api.test"
    assert summary["findings"] >= 1, summary
    reports = sorted(p for p in out.iterdir() if p.is_file())
    assert {p.suffix for p in reports} >= {".html", ".json", ".sarif", ".md", ".xml"}
    report_json = next(p for p in reports if p.name.endswith(".json"))
    assert "Basic [REDACTED]" in report_json.read_text(encoding="utf-8")

    history = [p for p in home.rglob("*") if p.is_file()]
    assert any(p.name == "scan.json" for p in history)
    for path in [*reports, *history]:
        text = path.read_text(encoding="utf-8", errors="replace")
        for secret in FORBIDDEN:
            assert secret not in text, f"{path.name} leaks a credential"
    for secret in FORBIDDEN:
        assert secret not in result.stdout and secret not in result.stderr


def test_cli_errors_mask_url_credentials(
    cli: Callable[..., Result], real_engine: list[tuple[str, str | None]]
) -> None:
    result = cli(
        "scan",
        "--target",
        f"ftp://alice:{TARGET_PASSWORD}@api.test",
        "--spec",
        "openapi.json",
        "--no-llm",
    )
    assert result.exit_code == 2
    assert "alice:***@api.test" in result.stderr
    for secret in FORBIDDEN:
        assert secret not in result.stdout and secret not in result.stderr


def test_diff_uses_url_credentials_and_masks_them(
    cli: Callable[..., Result], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old = tmp_path / "old.json"
    old.write_text(json.dumps(SPEC), encoding="utf-8")
    seen: list[tuple[str, str | None]] = []
    transport = guarded_target(seen)
    real_fetch = net.fetch_text

    async def fetch(url: str, **kwargs: Any) -> str:
        return await real_fetch(url, transport=transport, **kwargs)

    monkeypatch.setattr(net, "fetch_text", fetch)
    result = cli(
        "diff", str(old), f"http://bob:{SPEC_PASSWORD}@specs.test/openapi.json"
    )
    assert result.exit_code == 0, result.stderr
    assert seen == [("specs.test", f"Basic {BOB}")]
    assert "http://bob:***@specs.test/openapi.json" in result.stdout
    for secret in FORBIDDEN:
        assert secret not in result.stdout and secret not in result.stderr
