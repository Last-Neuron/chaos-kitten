"""Configuration precedence (defaults < file < env < flags) and option parsing."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli.errors import UsageError
from chaos_kitten.cli.options import (
    FailOn,
    Intensity,
    ScanOptions,
    build_overrides,
    config_warnings,
    normalize_formats,
    parse_header,
    preflight,
    prepare_output_dir,
    resolve_scan_config,
)
from chaos_kitten.exceptions import ConfigError, ProfileError, ReportError, SpecError
from tests.cli._support import TARGET

Cli = Callable[..., Result]

CONFIG = """\
version: 1
target:
  base_url: http://from-file.test
  headers:
    X-From-File: "1"
executor:
  rate_limit: 3
  max_concurrency: 2
scan:
  intensity: low
  profiles: [injection]
reporting:
  formats: [json]
  output_dir: ./file-reports
  fail_on: medium
auth:
  identities:
    default: {type: bearer, token: "${CK_FILE_TOKEN:-file-token}"}
"""


@pytest.fixture()
def config_file() -> Path:
    path = Path("chaos-kitten.yaml")
    path.write_text(CONFIG, encoding="utf-8")
    return path


# ------------------------------------------------------------------ precedence


def test_defaults_without_file(cli: Cli, fake_engine: Callable[..., Any]) -> None:
    recorder = fake_engine()
    assert cli("scan", "-t", TARGET).exit_code == 0
    config = recorder.config
    assert config.scan.intensity == "medium"
    assert config.reporting.formats == ["html", "json"]
    assert config.reporting.output_dir == "./chaos-kitten-reports"
    assert config.reporting.fail_on is None


def test_file_is_read_by_default(
    cli: Cli, fake_engine: Callable[..., Any], config_file: Path
) -> None:
    recorder = fake_engine()
    assert cli("scan", "--no-llm").exit_code == 0
    config = recorder.config
    assert config.target.base_url == "http://from-file.test"
    assert config.executor.rate_limit == 3
    assert config.scan.intensity == "low"
    assert config.scan.profiles == ["injection"]
    assert config.reporting.formats == ["json"]
    assert config.auth.identities["default"].token is not None
    assert config.auth.identities["default"].token.get_secret_value() == "file-token"


def test_env_overrides_file(
    cli: Cli, fake_engine: Callable[..., Any], config_file: Path
) -> None:
    recorder = fake_engine()
    env = {
        "CHAOS_KITTEN_TARGET": "http://from-env.test",
        "CHAOS_KITTEN_FAIL_ON": "critical",
        "CHAOS_KITTEN_TOKEN": "env-token",
    }
    assert cli("scan", "--no-llm", env=env).exit_code == 0
    config = recorder.config
    assert config.target.base_url == "http://from-env.test"
    assert (
        config.reporting.fail_on is not None
        and config.reporting.fail_on.value == "critical"
    )
    token = config.auth.identities["default"].token
    assert token is not None and token.get_secret_value() == "env-token"
    assert config.scan.intensity == "low"  # untouched keys keep the file's value


def test_flags_override_env_and_file(
    cli: Cli, fake_engine: Callable[..., Any], config_file: Path
) -> None:
    recorder = fake_engine()
    env = {
        "CHAOS_KITTEN_TARGET": "http://from-env.test",
        "CHAOS_KITTEN_FAIL_ON": "critical",
    }
    result = cli(
        "scan",
        "--no-llm",
        "--target",
        "http://from-flag.test",
        "--fail-on",
        "low",
        "--intensity",
        "HIGH",
        "--rate-limit",
        "7.5",
        "--concurrency",
        "4",
        "-P",
        "xss",
        "-P",
        "bola",
        "--exclude-profile",
        "cors",
        "-f",
        "sarif",
        "-f",
        "md",
        "-o",
        "flag-reports",
        "--min-confidence",
        "firm",
        "--max-requests",
        "99",
        "--header",
        "X-Flag: yes",
        "--allow-destructive",
        "--dry-run",
        "--goal",
        "find IDORs",
        "--fuzz",
        "--fuzz-level",
        "5",
        "--stateful",
        "--race",
        "--proxy",
        "http://127.0.0.1:8080",
        "--insecure",
        env=env,
    )
    assert result.exit_code == 0, result.stderr
    c = recorder.config
    assert c.target.base_url == "http://from-flag.test"
    assert c.reporting.fail_on is not None and c.reporting.fail_on.value == "low"
    assert c.scan.intensity == "high"
    assert c.executor.rate_limit == 7.5
    assert c.executor.max_concurrency == 4 and c.executor.per_host_concurrency == 4
    assert c.scan.profiles == ["xss", "bola"]
    assert c.scan.exclude_profiles == ["cors"]
    assert c.reporting.formats == ["sarif", "markdown"]
    assert c.reporting.output_dir == "flag-reports"
    assert c.reporting.min_confidence == "firm"
    assert c.safety.max_requests == 99
    assert c.target.headers == {"X-From-File": "1", "X-Flag": "yes"}  # merged
    assert c.safety.destructive_mode is True and c.safety.dry_run is True
    assert c.scan.goal == "find IDORs"
    assert c.scan.fuzz and c.scan.fuzz_level == 5 and c.scan.stateful and c.scan.race
    assert c.executor.proxy == "http://127.0.0.1:8080"
    assert c.executor.verify_tls is False


def test_explicit_config_path_via_env(
    cli: Cli, fake_engine: Callable[..., Any], tmp_path: Path
) -> None:
    recorder = fake_engine()
    other = tmp_path / "other.yaml"
    other.write_text(
        "version: 1\ntarget:\n  base_url: http://other.test\n", encoding="utf-8"
    )
    assert (
        cli("scan", "--no-llm", env={"CHAOS_KITTEN_CONFIG": str(other)}).exit_code == 0
    )
    assert recorder.config.target.base_url == "http://other.test"


def test_missing_config_file_is_exit_2(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine()
    result = cli("scan", "-c", "nope.yaml", "--no-llm")
    assert result.exit_code == 2
    assert "not found" in result.stderr


def test_cli_values_are_not_env_expanded(
    cli: Cli, fake_engine: Callable[..., Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CK_SECRET", "leak")
    recorder = fake_engine()
    assert (
        cli("scan", "-t", TARGET, "--no-llm", "--goal", "${CK_SECRET}").exit_code == 0
    )
    assert recorder.config.scan.goal == "${CK_SECRET}"


def test_legacy_config_keys_are_migrated_with_notes(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    recorder = fake_engine()
    Path("legacy.yaml").write_text(
        "target:\n  base_url: http://legacy.test\nagent:\n  llm_provider: none\n",
        encoding="utf-8",
    )
    result = cli("scan", "-c", "legacy.yaml")
    assert result.exit_code == 0, result.stderr
    assert recorder.config.target.base_url == "http://legacy.test"
    assert "warning:" in result.stderr


# ------------------------------------------------------------------ units


def test_parse_header() -> None:
    assert parse_header("X-Api-Key: abc: def") == ("X-Api-Key", "abc: def")
    assert parse_header("  Accept :  application/json ") == (
        "Accept",
        "application/json",
    )
    for bad in (
        "nocolon",
        ": value",
        "Bad Name: x",
        "X-Ok: a\r\nInjected: 1",
        "X: a\nb",
        "X: \x00",
    ):
        with pytest.raises(UsageError):
            parse_header(bad)


def test_normalize_formats() -> None:
    assert normalize_formats(["html,json", "MD", "junit-xml", "html"]) == [
        "html",
        "json",
        "markdown",
        "junit",
    ]
    with pytest.raises(ReportError):
        normalize_formats(["docx"])


def test_build_overrides_only_given_values() -> None:
    assert build_overrides(ScanOptions()) == {}
    tree = build_overrides(
        ScanOptions(intensity=Intensity.low, fail_on=FailOn.none, no_llm=True)
    )
    assert tree == {"scan": {"intensity": "low"}, "llm": {"provider": "none"}}


def test_empty_token_rejected() -> None:
    with pytest.raises(UsageError):
        resolve_scan_config(ScanOptions(target=TARGET, token="  "))


def test_no_target_mentions_init_and_demo() -> None:
    with pytest.raises(ConfigError) as info:
        resolve_scan_config(ScanOptions())
    assert info.value.hint is not None
    assert "chaos-kitten init" in info.value.hint and "--demo" in info.value.hint


def test_preflight_checks(tmp_path: Path) -> None:
    ok = resolve_scan_config(ScanOptions(target=TARGET))
    preflight(ok)
    with pytest.raises(SpecError):
        preflight(
            resolve_scan_config(
                ScanOptions(target=TARGET, spec=str(tmp_path / "x.yaml"))
            )
        )
    preflight(
        resolve_scan_config(
            ScanOptions(target=TARGET, spec="https://example.com/openapi.json")
        )
    )
    bad_dir = Path("chaos-kitten.yaml")
    bad_dir.write_text(
        f"version: 1\ntarget: {{base_url: {TARGET}}}\nscan: {{profile_dirs: [./nope]}}\n",
        encoding="utf-8",
    )
    with pytest.raises(ProfileError):
        preflight(resolve_scan_config(ScanOptions()))
    bad_dir.write_text(
        f"version: 1\ntarget: {{base_url: {TARGET}}}\nexecutor: {{ca_bundle: ./nope.pem}}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        preflight(resolve_scan_config(ScanOptions()))


def test_prepare_output_dir(tmp_path: Path) -> None:
    out = prepare_output_dir(tmp_path / "a" / "b")
    assert out.is_dir()
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(ReportError):
        prepare_output_dir(blocker)


def test_config_warnings() -> None:
    config = resolve_scan_config(
        ScanOptions(target=TARGET, allow_destructive=True, insecure=True)
    )
    warnings = " ".join(config_warnings(config))
    assert "destructive" in warnings and "TLS" in warnings
