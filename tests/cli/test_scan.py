"""``chaos-kitten scan`` with a fake engine: exit codes, JSON output, reports, preflight."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli import net
from chaos_kitten.cli import runner as runner_module
from chaos_kitten.cli.exit_codes import ExitCode, scan_exit_code
from chaos_kitten.cli.summary import SUMMARY_KEYS
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult, ScanStatus
from tests.cli._support import TARGET, make_finding, make_result, write_spec

Cli = Callable[..., Result]


def _scan(cli: Cli, *extra: str, env: dict[str, str] | None = None) -> Result:
    return cli("scan", "--target", TARGET, "--no-llm", *extra, env=env)


# --------------------------------------------------------------- exit code matrix


@pytest.mark.parametrize(
    ("status", "findings", "errors", "fail_on", "expected"),
    [
        (ScanStatus.COMPLETED, [], [], None, ExitCode.OK),
        (ScanStatus.COMPLETED, [Severity.CRITICAL], [], None, ExitCode.OK),
        (ScanStatus.COMPLETED, [Severity.HIGH], [], Severity.HIGH, ExitCode.FINDINGS),
        (ScanStatus.COMPLETED, [Severity.MEDIUM], [], Severity.HIGH, ExitCode.OK),
        (ScanStatus.COMPLETED, [Severity.INFO], [], Severity.INFO, ExitCode.FINDINGS),
        (ScanStatus.INCOMPLETE, [], ["budget exhausted"], None, ExitCode.INCOMPLETE),
        (ScanStatus.INCOMPLETE, [Severity.HIGH], [], Severity.LOW, ExitCode.INCOMPLETE),
        (
            ScanStatus.FAILED,
            [],
            ["authentication failed: login returned 401"],
            None,
            ExitCode.USAGE,
        ),
        (
            ScanStatus.FAILED,
            [],
            ["could not load the API specification ./x.yaml: not found"],
            None,
            ExitCode.USAGE,
        ),
        (ScanStatus.FAILED, [], ["no endpoints to test"], None, ExitCode.INCOMPLETE),
        (ScanStatus.FAILED, [], [], None, ExitCode.INCOMPLETE),
        (ScanStatus.CANCELLED, [Severity.HIGH], [], Severity.LOW, ExitCode.INTERRUPTED),
    ],
)
def test_scan_exit_code_matrix(
    status: ScanStatus,
    findings: list[Severity],
    errors: list[str],
    fail_on: Severity | None,
    expected: ExitCode,
) -> None:
    result = make_result(
        status=status, findings=[make_finding(s) for s in findings], errors=errors
    )
    assert scan_exit_code(result, fail_on) is expected


@pytest.mark.parametrize(
    ("failure", "errors", "expected"),
    [
        ("auth", ["login returned 401"], ExitCode.USAGE),
        (
            "spec",
            ["GraphQL introspection of /graphql returned HTTP 403"],
            ExitCode.USAGE,
        ),
        ("config", ["a scan with id 'x' already exists"], ExitCode.USAGE),
        ("target_unreachable", ["the target is unreachable"], ExitCode.INCOMPLETE),
        (
            "no_endpoints",
            ["the API specification describes no endpoints"],
            ExitCode.INCOMPLETE,
        ),
        ("internal", ["internal error: ValueError: boom"], ExitCode.INCOMPLETE),
        # the structured kind wins over a misleading message prefix
        ("internal", ["authentication failed: bug"], ExitCode.INCOMPLETE),
        ("spec", [], ExitCode.USAGE),
    ],
)
def test_structured_failure_kind_decides_the_exit_code(
    failure: str, errors: list[str], expected: ExitCode
) -> None:
    result = make_result(status=ScanStatus.FAILED, errors=errors)
    result.failure = failure  # type: ignore[assignment]
    assert scan_exit_code(result, Severity.LOW) is expected


def test_interrupted_flag_wins() -> None:
    assert scan_exit_code(make_result(), None, interrupted=True) is ExitCode.INTERRUPTED


@pytest.mark.parametrize(
    ("status", "findings", "args", "code"),
    [
        (ScanStatus.COMPLETED, [], [], 0),
        (ScanStatus.COMPLETED, [Severity.HIGH], [], 0),
        (ScanStatus.COMPLETED, [Severity.HIGH], ["--fail-on", "high"], 1),
        (ScanStatus.COMPLETED, [Severity.HIGH], ["--fail-on", "CRITICAL"], 0),
        (ScanStatus.COMPLETED, [Severity.LOW], ["--fail-on", "none"], 0),
        (ScanStatus.INCOMPLETE, [], [], 3),
        (ScanStatus.CANCELLED, [], [], 130),
    ],
)
def test_cli_exit_codes(
    cli: Cli,
    fake_engine: Callable[..., Any],
    status: ScanStatus,
    findings: list[Severity],
    args: list[str],
    code: int,
) -> None:
    fake_engine(
        make_result(status=status, findings=[make_finding(s) for s in findings])
    )
    result = _scan(cli, *args)
    assert result.exit_code == code, result.stderr


def test_setup_failure_exits_2(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    fake_engine(
        make_result(
            status=ScanStatus.FAILED, errors=["authentication failed: bad password"]
        )
    )
    result = _scan(cli)
    assert result.exit_code == 2
    assert "authentication failed" in result.stdout


def test_fail_on_from_config_and_cli_none_overrides(
    cli: Cli, fake_engine: Callable[..., Any], tmp_path: Path
) -> None:
    fake_engine(make_result(findings=[make_finding(Severity.HIGH)]))
    config = Path("ck.yaml")
    config.write_text(
        f"version: 1\ntarget:\n  base_url: {TARGET}\nreporting:\n  fail_on: medium\n",
        encoding="utf-8",
    )
    assert cli("scan", "-c", str(config), "--no-llm").exit_code == 1
    assert (
        cli("scan", "-c", str(config), "--no-llm", "--fail-on", "none").exit_code == 0
    )


def test_engine_interrupt_without_result_exits_130(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(make_result(), raise_interrupt=True)
    result = _scan(cli, "--json-output")
    assert result.exit_code == 130
    summary = json.loads(result.stdout)
    assert summary["exit_code"] == 130
    assert summary["status"] == "error"


def test_engine_interrupt_with_partial_result_writes_reports(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    partial = make_result(status=ScanStatus.CANCELLED, findings=[make_finding()])

    def set_partial(engine: Any) -> None:
        engine.result = partial

    fake_engine(partial, raise_interrupt=True, on_run=set_partial)
    result = _scan(cli, "-o", "out", "-f", "json")
    assert result.exit_code == 130
    assert Path("out/chaos-kitten-report.json").is_file()


class _SignalledEngine:
    """Sends ``signum`` to its own process mid-scan, like ``docker stop`` does."""

    def __init__(self, signum: int, *, times: int = 1) -> None:
        self.signum = signum
        self.times = times
        self.cancelled = False
        self.result: ScanResult | None = None
        self.scan_id = "20261213-101500-abc123"

    async def run(self) -> ScanResult:
        for _ in range(self.times):
            os.kill(os.getpid(), self.signum)
            await asyncio.sleep(0.05)
        for _ in range(200):  # the CLI must cancel us
            if self.cancelled and self.times == 1:
                self.result = make_result(
                    status=ScanStatus.CANCELLED, findings=[make_finding()]
                )
                return self.result
            await asyncio.sleep(0.01)
        raise AssertionError("the signal did not cancel the scan")

    def cancel(self) -> None:
        self.cancelled = True


def _signal_names() -> list[str]:
    return [signal.Signals(s).name for s in runner_module.INTERRUPT_SIGNALS]


@pytest.fixture()
def caught() -> Iterator[list[int]]:
    """Python-level handlers for the interrupt signals: a safety net (a signal
    the CLI failed to handle must not kill the test run) and a witness."""
    received: list[int] = []
    names = ("SIGINT", "SIGTERM", "SIGHUP")
    previous = {
        signum: signal.signal(signum, lambda s, f: received.append(s))
        for signum in (getattr(signal, n) for n in names if hasattr(signal, n))
    }
    try:
        yield received
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


_POSIX_ONLY = pytest.mark.skipif(
    sys.platform == "win32", reason="signals are delivered differently on Windows"
)


@_POSIX_ONLY
@pytest.mark.parametrize("name", _signal_names())
def test_termination_signals_end_the_scan_gracefully(
    cli: Cli,
    monkeypatch: pytest.MonkeyPatch,
    caught: list[int],
    name: str,
) -> None:
    """docker stop / CI timeouts send SIGTERM: same path as Ctrl+C."""
    signum = signal.Signals[name]
    handler_before = signal.getsignal(signum)
    engines: list[_SignalledEngine] = []

    def factory(config: Any, **kwargs: Any) -> _SignalledEngine:
        engines.append(_SignalledEngine(signum))
        return engines[-1]

    monkeypatch.setattr(runner_module, "ENGINE_FACTORY", factory)
    result = _scan(cli, "--json-output", "-o", "out", "-f", "json")
    assert result.exit_code == ExitCode.INTERRUPTED, result.stderr
    assert engines[0].cancelled
    summary = json.loads(result.stdout)
    assert summary["status"] == "cancelled"
    assert summary["exit_code"] == 130
    assert summary["findings"] == 1
    assert Path("out/chaos-kitten-report.json").is_file()  # partial report
    assert f"Interrupted ({'Ctrl+C' if name == 'SIGINT' else name})" in result.stderr
    assert caught == []  # handled by the CLI, not by the previous handler
    assert signal.getsignal(signum) is handler_before  # handler restored


@_POSIX_ONLY
def test_second_termination_signal_abandons_the_scan(
    cli: Cli, monkeypatch: pytest.MonkeyPatch, caught: list[int]
) -> None:
    monkeypatch.setattr(
        runner_module,
        "ENGINE_FACTORY",
        lambda config, **kwargs: _SignalledEngine(signal.SIGTERM, times=2),
    )
    result = _scan(cli, "--json-output")
    assert result.exit_code == 130
    assert json.loads(result.stdout)["exit_code"] == 130
    assert "Second SIGTERM: abandoning the scan." in result.stderr
    assert caught == []


# ------------------------------------------------------------------ JSON output


def test_json_output_is_one_line_on_stdout(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(
        make_result(
            findings=[make_finding(Severity.CRITICAL), make_finding(Severity.LOW)]
        )
    )
    result = _scan(
        cli, "--json-output", "--fail-on", "high", "-o", "reports", "-f", "json,sarif"
    )
    assert result.exit_code == 1
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, result.stdout
    summary = json.loads(lines[0])
    assert set(SUMMARY_KEYS) <= set(summary)
    assert summary["status"] == "completed"
    assert summary["findings"] == 2
    assert summary["counts"]["critical"] == 1 and summary["counts"]["low"] == 1
    assert summary["max_severity"] == "critical"
    assert summary["exit_code"] == 1
    assert summary["fail_on"] == "high"
    assert set(summary["reports"]) == {"json", "sarif"}
    assert summary["reports"]["json"].endswith("chaos-kitten-report.json")
    assert Path(summary["reports"]["sarif"]).is_file()
    assert summary["data_dir"]
    # every human line went to stderr
    assert "Findings" in result.stderr or "finding" in result.stderr


def test_json_output_on_config_error(cli: Cli) -> None:
    result = cli("scan", "--json-output")
    assert result.exit_code == 2
    summary = json.loads(result.stdout)
    assert summary["status"] == "error"
    assert summary["exit_code"] == 2
    assert "No target configured" in summary["errors"][0]
    assert "chaos-kitten init" in result.stderr


@pytest.mark.parametrize(
    ("args", "mentions"),
    [
        (("--intensity", "extreme"), "extreme"),
        (("--fuzz-level", "9"), "--fuzz-level"),
        (("--max-requests", "0"), "--max-requests"),
        (("--bogus",), "--bogus"),
        (("--fail-on",), "--fail-on"),  # missing value
    ],
)
def test_json_output_on_usage_errors(
    cli: Cli,
    fake_engine: Callable[..., Any],
    args: tuple[str, ...],
    mentions: str,
) -> None:
    """Click rejects these before the command runs: still one JSON object."""
    recorder = fake_engine(make_result())
    result = _scan(cli, "--json-output", *args)
    assert result.exit_code == ExitCode.USAGE
    lines = result.stdout.splitlines()
    assert len(lines) == 1, result.stdout
    summary = json.loads(lines[0])
    assert set(SUMMARY_KEYS) <= set(summary)
    assert summary["status"] == "error"
    assert summary["exit_code"] == 2
    assert summary["failure"] == "usage"
    assert mentions in summary["errors"][0]
    assert mentions in result.stderr  # click's own message is unchanged
    assert recorder.engines == []


def test_usage_errors_without_json_output_keep_stdout_empty(cli: Cli) -> None:
    result = _scan(cli, "--intensity", "extreme")
    assert result.exit_code == 2
    assert result.stdout == ""
    assert "extreme" in result.stderr


def test_quiet_prints_one_line(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    fake_engine(make_result(findings=[make_finding()]))
    result = _scan(cli, "--quiet", "-o", "q")
    assert result.exit_code == 0
    assert result.stdout == ""
    assert "chaos-kitten: completed, 1 finding(s)" in result.stderr
    assert "/\\_/\\" not in result.stderr  # no banner


def test_quiet_line_is_not_wrapped_on_narrow_consoles(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    fake_engine(make_result(findings=[make_finding()]))
    result = _scan(cli, "--quiet", "-o", "q")
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    assert len(lines) == 1, result.stderr
    assert lines[0].startswith("chaos-kitten: completed") and "exit 0" in lines[0]


def test_default_output_reports_and_summary(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(make_result(findings=[make_finding()]))
    result = _scan(cli)
    assert result.exit_code == 0
    assert Path("chaos-kitten-reports/chaos-kitten-report.html").is_file()
    assert Path("chaos-kitten-reports/chaos-kitten-report.json").is_file()
    assert "Scan 20261213-101500-abc123" in result.stdout
    assert "exit 0 (no --fail-on threshold set)" in result.stdout
    assert "Chaos Kitten" in result.stderr  # banner + progress on stderr


def test_progress_shows_phases_and_findings(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(
        make_result(findings=[make_finding(title="Reflected XSS", parameter="name")])
    )
    result = _scan(cli)
    assert f"Scanning {TARGET} with 2 attack profile(s)" in result.stderr
    assert "sniffing out endpoints" in result.stderr
    assert "ok discovery" in result.stderr
    assert "Reflected XSS" in result.stderr
    assert "halfway there" in result.stderr  # engine info log events


# ------------------------------------------------------------------ preflight


def test_invalid_format_fails_before_engine(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    recorder = fake_engine()
    result = _scan(cli, "-f", "docx")
    assert result.exit_code == 2
    assert "Unknown report format" in result.stderr
    assert recorder.configs == []


def test_pdf_without_extra_fails_before_engine(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    import chaos_kitten.reporting as reporting

    monkeypatch.setattr(reporting, "pdf_available", lambda: False)
    recorder = fake_engine()
    result = _scan(cli, "-f", "pdf")
    assert result.exit_code == 2
    assert "chaos-kitten[pdf]" in result.stderr
    assert recorder.configs == []


def test_missing_local_spec_fails_fast(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    recorder = fake_engine()
    result = _scan(cli, "--spec", "missing.yaml")
    assert result.exit_code == 2
    assert "API spec not found" in result.stderr
    assert recorder.configs == []


def test_invalid_header_is_a_usage_error(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    assert _scan(cli, "--header", "no-colon").exit_code == 2
    assert _scan(cli, "--header", "Bad Name: x").exit_code == 2


def test_interactive_needs_a_terminal(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    recorder = fake_engine()
    result = _scan(cli, "--interactive")
    assert result.exit_code == 2
    assert "needs a terminal" in result.stderr
    assert recorder.configs == []


def test_unwritable_output_dir(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    fake_engine()
    Path("blocker").write_text("x", encoding="utf-8")
    result = _scan(cli, "-o", "blocker/reports")
    assert result.exit_code == 2
    assert "report directory" in result.stderr


def test_invalid_config_file(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    fake_engine()
    Path("chaos-kitten.yaml").write_text(
        "version: 1\ntarget: {base_url: x}\nbogus: 1\n", encoding="utf-8"
    )
    result = cli("scan", "--no-llm")
    assert result.exit_code == 2
    assert "Invalid configuration" in result.stderr


def test_unset_env_reference_is_explained(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    Path("chaos-kitten.yaml").write_text(
        "version: 1\ntarget: {base_url: http://127.0.0.1:9}\n"
        "auth:\n  identities:\n    default: {type: bearer, token: '${CK_TEST_TOKEN}'}\n",
        encoding="utf-8",
    )
    result = cli("scan", "--no-llm")
    assert result.exit_code == 2
    assert "CK_TEST_TOKEN" in result.stderr


# ------------------------------------------------------------------ demo


def test_demo_lab_not_running(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    probed: list[str] = []

    def probe(url: str, **_: Any) -> net.ProbeResult:
        probed.append(url)
        return net.ProbeResult(False, url, error="connection failed (refused)")

    monkeypatch.setattr(net, "PROBE", probe)
    recorder = fake_engine()
    result = cli("scan", "--demo")
    assert result.exit_code == 2
    assert "chaos-kitten demo" in result.stderr
    assert probed == ["http://127.0.0.1:5000/api/health"]
    assert recorder.configs == []


def test_demo_uses_bundled_config(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        net, "PROBE", lambda url, **_: net.ProbeResult(True, url, status=200)
    )
    recorder = fake_engine()
    result = cli("scan", "--demo", "--max-requests", "50")
    assert result.exit_code == 0, result.stderr
    config = recorder.config
    assert config.target.base_url == "http://127.0.0.1:5000"
    assert config.target.spec and config.target.spec.endswith("openapi.yaml")
    assert config.safety.max_requests == 50
    assert config.llm.provider == "none"


def test_demo_refuses_remote_target_and_config(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    assert cli("scan", "--demo", "--target", "https://example.com").exit_code == 2
    Path("c.yaml").write_text(
        "version: 1\ntarget: {base_url: http://127.0.0.1:9}\n", encoding="utf-8"
    )
    result = cli("scan", "--demo", "-c", "c.yaml")
    assert result.exit_code == 2
    assert "--demo cannot be combined with --config" in result.stderr


# ------------------------------------------------------------------ misc


def test_engine_receives_store_events_and_profiles(
    cli: Cli, fake_engine: Callable[..., Any], home: Path
) -> None:
    recorder = fake_engine()
    assert _scan(cli, "--name", "nightly", "-P", "sqli").exit_code == 0
    kwargs = recorder.kwargs[-1]
    assert kwargs["name"] == "nightly"
    assert [p.id for p in kwargs["profiles"]] == ["sqli"]
    assert kwargs["interceptor"] is None
    assert kwargs["llm"] is None
    assert Path(kwargs["store"].root) == home.resolve()


def test_data_dir_flag(
    cli: Cli, fake_engine: Callable[..., Any], tmp_path: Path
) -> None:
    recorder = fake_engine()
    target_dir = tmp_path / "elsewhere"
    assert _scan(cli, "--data-dir", str(target_dir), "--json-output").exit_code == 0
    assert Path(recorder.kwargs[-1]["store"].root) == target_dir.resolve()


def test_spec_file_is_passed_through(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    recorder = fake_engine()
    write_spec(Path("openapi.json"))
    assert _scan(cli, "-s", "openapi.json").exit_code == 0
    assert recorder.config.target.spec == "openapi.json"


def test_explicit_llm_provider_unavailable_warns(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    result = cli("scan", "--target", TARGET, "--llm-provider", "anthropic")
    assert result.exit_code == 0
    assert "AI assistant off" in result.stderr


def test_dangerous_settings_are_announced(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    result = _scan(cli, "--allow-destructive", "--insecure")
    assert "destructive mode is ON" in result.stderr
    assert "TLS certificate verification is OFF" in result.stderr


def test_unexpected_engine_error_is_internal_exit_3(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_factory(config: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module, "ENGINE_FACTORY", broken_factory)
    result = _scan(cli, "--json-output")
    assert result.exit_code == 3
    assert "internal error" in result.stderr
    assert "Traceback" not in result.stderr
    assert json.loads(result.stdout)["exit_code"] == 3


def test_unexpected_error_traceback_with_verbose(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken_factory(config: Any, **kwargs: Any) -> Any:
        raise RuntimeError("boom")

    monkeypatch.setattr(runner_module, "ENGINE_FACTORY", broken_factory)
    result = cli("-v", "scan", "--target", TARGET, "--no-llm")
    assert result.exit_code == 3
    assert "Traceback" in result.stderr


def test_target_controlled_text_cannot_inject_escapes(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    evil = make_finding(title="Pwned \x1b]0;owned\x07[bold red]markup[/bold red]")
    fake_engine(make_result(findings=[evil]))
    result = _scan(cli)
    combined = result.stdout + result.stderr
    assert "\x1b]0;" not in combined
    assert "\x07" not in combined
    assert "[bold red]markup[/bold red]" in combined  # shown literally, not interpreted


def test_scan_result_json_report_round_trips(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(make_result(findings=[make_finding()]))
    assert _scan(cli, "-f", "json", "-o", "r").exit_code == 0
    loaded = ScanResult.model_validate_json(
        Path("r/chaos-kitten-report.json").read_text("utf-8")
    )
    assert loaded.findings[0].rule_id == "sqli.error"


def test_configured_secrets_are_masked_in_llm_prompts(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The CLI hands every configured secret to the assistant (masked in prompts)."""
    import chaos_kitten.llm as llm_module

    seen: dict[str, Any] = {}

    def fake_create_assistant(config: Any, **kwargs: Any) -> Any:
        seen.update(kwargs)
        return None

    monkeypatch.setattr(llm_module, "create_assistant", fake_create_assistant)
    fake_engine()
    result = cli(
        "scan",
        "--target",
        TARGET,
        "--llm-provider",
        "anthropic",
        "--token",
        "tok-not-real-123",
        "--header",
        "X-Api-Key: key-not-real-456",
    )
    assert result.exit_code == 0, result.stderr
    secrets = set(seen["secrets"])
    assert {"tok-not-real-123", "key-not-real-456"} <= secrets
    assert seen["allowed_hosts"] == ["127.0.0.1"]
