"""``chaos-kitten accept``, ``scan --accepted`` and ``scans compare``."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.accepted import load_accepted
from chaos_kitten.cli.github import build_annotations
from chaos_kitten.engine import RunStore
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Acceptance
from chaos_kitten.models.scan import ScanResult
from tests.cli._support import TARGET, make_finding, make_result, write_spec

Cli = Callable[..., Result]
FILE = "chaos-kitten-accepted.yaml"
HIGH = make_finding(Severity.HIGH)
LOW = make_finding(Severity.LOW, path="/x", rule_id="headers.missing")


@pytest.fixture()
def report() -> str:
    return save("scan.json", make_result(findings=[HIGH, LOW]))


def save(name: str, result: ScanResult) -> str:
    Path(name).write_text(result.model_dump_json(), encoding="utf-8")
    return name


# --------------------------------------------------------------------- accept


def test_accept_one_by_the_start_of_its_id(cli: Cli, report: str) -> None:
    result = cli("accept", report, "--id", HIGH.id[:8], "-r", "VPN only")
    assert result.exit_code == 0, result.stderr
    assert "1 finding(s) accepted" in result.stdout
    (entry,) = load_accepted(FILE)
    assert (entry.id, entry.rule, entry.where, entry.reason) == (
        HIGH.id,
        "sqli.error",
        "GET /search [q]",
        "VPN only",
    )
    assert entry.severity is Severity.HIGH


def test_accept_by_rule_and_all_adds_only_new_ones(cli: Cli, report: str) -> None:
    cli("accept", report, "--rule", "headers.missing", "-r", "later")
    result = cli("accept", report, "--all", "-r", "start", "--until", "2999-01-31")
    assert "1 finding(s) accepted" in result.stdout
    assert "1 already there" in result.stdout
    assert [(e.reason, str(e.until)) for e in load_accepted(FILE)] == [
        ("later", "None"),
        ("start", "2999-01-31"),
    ]


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "say which findings"),
        (["--id", "zzz"], "is not a finding of this scan"),
        (["--id", ""], "fits several findings"),
        (["--rule", "nope"], "no finding of rule nope"),
        (["--all", "--until", "2001-01-01"], "in the past"),
        (["--all", "--reason", " "], "--reason is empty"),
    ],
)
def test_accept_usage_errors(
    cli: Cli, report: str, args: list[str], message: str
) -> None:
    result = cli("accept", report, "--reason", "x", *args)
    assert result.exit_code == 2
    assert message in result.stderr
    assert not Path(FILE).exists()


# --------------------------------------------------------------------- scan


def run_scan(cli: Cli, *args: str) -> Result:
    spec = str(write_spec(Path("spec.json")))
    return cli("scan", "-t", TARGET, "-s", spec, "--no-llm", "--fail-on", "high", *args)


def test_a_scan_fails_only_on_new_findings(
    cli: Cli, fake_engine: Callable[..., Any], report: str, home: Path
) -> None:
    result_ = make_result(findings=[HIGH.model_copy(), LOW.model_copy()])
    fake_engine(result_)
    assert run_scan(cli).exit_code == 1
    cli("accept", report, "--id", HIGH.id, "-r", "VPN only")
    RunStore(home).save_result(result_)
    result = run_scan(cli, "--accepted", FILE, "--json-output")
    assert result.exit_code == 0, result.stderr
    summary = json.loads(result.stdout)
    assert (summary["findings"], summary["accepted"]) == (2, 1)
    assert "nothing new at or above high" in result.stderr
    # The dashboard reads the stored scan.
    assert RunStore(home).load_result(result_.id).accepted_count() == 1
    fake_engine(make_result(findings=[make_finding(Severity.HIGH, path="/new")]))
    again = run_scan(cli, "--accepted", FILE)
    assert again.exit_code == 1
    assert "1 accepted finding(s) were not reported" in again.stderr


def test_the_config_can_name_the_file(
    cli: Cli, fake_engine: Callable[..., Any], report: str
) -> None:
    cli("accept", report, "--all", "-r", "start")
    fake_engine(make_result(findings=[HIGH.model_copy()]))
    Path("ck.yaml").write_text(
        f"version: 1\ntarget:\n  base_url: {TARGET}\n"
        f"reporting:\n  fail_on: high\n  accepted: {FILE}\n",
        encoding="utf-8",
    )
    assert cli("scan", "-c", "ck.yaml", "--no-llm").exit_code == 0


def test_the_file_is_read_before_the_scan(
    cli: Cli, fake_engine: Callable[..., Any], report: str
) -> None:
    cli("accept", report, "--all", "-r", "start")
    fake_engine(
        make_result(findings=[HIGH.model_copy()]),
        on_run=lambda engine: Path(FILE).unlink(),
    )
    assert run_scan(cli, "--accepted", FILE).exit_code == 0
    assert Path("chaos-kitten-reports/chaos-kitten-report.html").is_file()


@pytest.mark.parametrize("text", [None, "version: 7\n"])
def test_a_missing_or_broken_file_stops_the_scan_first(
    cli: Cli, fake_engine: Callable[..., Any], text: str | None
) -> None:
    recorder = fake_engine(make_result())
    if text is not None:
        Path(FILE).write_text(text)
    assert run_scan(cli, "--accepted", FILE).exit_code == 2
    assert recorder.engines == []


def test_accepted_findings_get_no_annotation() -> None:
    known = HIGH.model_copy(update={"accepted": Acceptance(reason="x")})
    lines = build_annotations(make_result(findings=[known, LOW]))
    assert len(lines) == 1
    assert "headers.missing" in lines[0]


# ------------------------------------------------------------------- compare


def test_compare(cli: Cli) -> None:
    old = save("old.json", make_result(findings=[HIGH, LOW]))
    new = save(
        "new.json",
        make_result(findings=[LOW, make_finding(Severity.MEDIUM, path="/new")]),
    )
    result = cli("scans", "compare", old, new)
    assert result.exit_code == 0, result.stderr
    assert "New (1)" in result.stdout
    assert "Fixed (1)" in result.stdout
    assert "1 new, 0 more severe, 1 fixed, 0 not tested, 1 unchanged" in result.stdout
    assert cli("scans", "compare", old, new, "--fail-on", "medium").exit_code == 1
    assert cli("scans", "compare", old, new, "--fail-on", "high").exit_code == 0
    data = json.loads(cli("scans", "compare", old, new, "--json").stdout)
    assert data["summary"]["new"] == 1


def test_compare_warns_about_different_targets(cli: Cli) -> None:
    old = save("old.json", make_result())
    new = save("new.json", make_result(target="http://127.0.0.1:8"))
    assert "different targets" in cli("scans", "compare", old, new).stderr
