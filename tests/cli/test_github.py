"""GitHub Actions output: annotation formatting, escaping, the cap, and the job summary."""

from __future__ import annotations

import io
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from typer.testing import Result

from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.github import (
    MAX_ANNOTATIONS,
    WorkflowCommandGuard,
    annotation_level,
    append_step_summary,
    build_annotations,
    emit_annotations,
    escape_data,
    escape_property,
    guard_std_streams,
    is_github_actions,
    neutralize_workflow_commands,
    operation_line,
    spec_location,
    workspace_relative,
)
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanStatus
from tests.cli._support import TARGET, make_finding, make_result

Cli = Callable[..., Result]

SPEC_YAML = """\
openapi: 3.0.3
info: {title: t, version: '1'}
paths:
  /health:
    get:
      responses: {'200': {description: ok}}
  /search:
    post:
      responses: {'200': {description: ok}}
    get:
      parameters: []
      responses: {'200': {description: ok}}
"""


def test_escaping() -> None:
    assert escape_data("100% done\r\nnext") == "100%25 done%0D%0Anext"
    assert escape_property("a:b,c%\n") == "a%3Ab%2Cc%25%0A"
    # the legacy marker is broken inside annotations too
    assert "##[" not in escape_data("x ##[group]y")
    assert escape_data("x ##[group]y").replace("\u200b", "") == "x ##[group]y"


def test_levels() -> None:
    assert annotation_level(Severity.CRITICAL) == "error"
    assert annotation_level(Severity.HIGH) == "error"
    assert annotation_level(Severity.MEDIUM) == "warning"
    assert annotation_level(Severity.LOW) == "warning"
    assert annotation_level(Severity.INFO) == "notice"


def test_is_github_actions() -> None:
    assert is_github_actions({"GITHUB_ACTIONS": "true"})
    assert is_github_actions({"GITHUB_ACTIONS": "TRUE"})
    assert not is_github_actions({"GITHUB_ACTIONS": "false"})
    assert not is_github_actions({})


def test_operation_line() -> None:
    lines = SPEC_YAML.splitlines()
    assert operation_line(lines, "GET", "/search") == 10
    assert operation_line(lines, "POST", "/search") == 8
    assert operation_line(lines, "GET", "/health") == 5
    assert (
        operation_line(lines, "DELETE", "/health") == 4
    )  # falls back to the path line
    assert operation_line(lines, "GET", "/missing") is None
    assert operation_line([], "GET", "/search") is None


def test_annotation_format_with_file_and_line() -> None:
    result = make_result(
        findings=[make_finding(Severity.HIGH, title="SQL injection, error-based")]
    )
    lines = build_annotations(
        result, spec_file="api/openapi.yaml", spec_lines=SPEC_YAML.splitlines()
    )
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith(
        "::error file=api/openapi.yaml,line=10,title=Chaos Kitten%3A SQL injection%2C error-based::"
    )
    assert (
        "GET /search" in line and "(parameter q)" in line and "Rule sqli.error" in line
    )


def test_annotations_are_sorted_and_capped() -> None:
    findings = [make_finding(Severity.LOW, path=f"/l{i}") for i in range(60)]
    findings.append(make_finding(Severity.CRITICAL, path="/c"))
    lines = build_annotations(make_result(findings=findings))
    assert len(lines) == MAX_ANNOTATIONS + 1
    assert lines[0].startswith("::error ")
    assert "/c" in lines[0]
    assert lines[-1].startswith("::notice title=Chaos Kitten::11 more finding(s)")


def test_annotation_injection_is_neutralised() -> None:
    evil = make_finding(
        Severity.HIGH,
        title="x\n::add-mask::secret\r\n::error::fake",
        path="/a,b:c",
        parameter="p%0A",
    )
    (line,) = build_annotations(make_result(findings=[evil]))
    # one physical line, no raw CR/LF, '%' escaped so %0A cannot decode to a newline
    assert "\n" not in line and "\r" not in line
    assert "p%250A" in line
    title = re.match(r"::error title=([^:]*)::", line)
    assert title is not None
    assert "," not in title.group(1)


def test_workspace_relative(tmp_path: Path) -> None:
    spec = tmp_path / "api" / "openapi.yaml"
    spec.parent.mkdir()
    spec.write_text(SPEC_YAML, encoding="utf-8")
    assert (
        workspace_relative(spec, {"GITHUB_WORKSPACE": str(tmp_path)})
        == "api/openapi.yaml"
    )
    assert (
        workspace_relative(spec, {"GITHUB_WORKSPACE": str(tmp_path / "other")}) is None
    )


def test_spec_location_local_and_remote(tmp_path: Path) -> None:
    spec = tmp_path / "openapi.yaml"
    spec.write_text(SPEC_YAML, encoding="utf-8")
    env = {"GITHUB_WORKSPACE": str(tmp_path)}
    file, lines = spec_location(make_result(spec_source=str(spec)), env)
    assert file == "openapi.yaml" and lines[0].startswith("openapi")
    assert spec_location(
        make_result(spec_source="https://x.test/openapi.json"), env
    ) == (None, [])
    assert spec_location(make_result(spec_source=None), env) == (None, [])


def test_emit_annotations_writes_lines(tmp_path: Path) -> None:
    stream = io.StringIO()
    count = emit_annotations(
        make_result(findings=[make_finding()]),
        stream,
        {"GITHUB_WORKSPACE": str(tmp_path)},
    )
    assert count == 1
    assert stream.getvalue().startswith("::error ")


def test_append_step_summary(tmp_path: Path) -> None:
    target = tmp_path / "summary.md"
    target.write_text("previous\n", encoding="utf-8")
    assert (
        append_step_summary("# Hello", {"GITHUB_STEP_SUMMARY": str(target)}) == target
    )
    assert target.read_text(encoding="utf-8") == "previous\n# Hello\n\n"
    assert append_step_summary("x", {}) is None
    assert (
        append_step_summary(
            "x", {"GITHUB_STEP_SUMMARY": str(tmp_path / "no" / "dir.md")}
        )
        is None
    )


# ------------------------------------------------------------------ via the CLI


def _github_env(tmp_path: Path) -> dict[str, str]:
    return {
        "GITHUB_ACTIONS": "true",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary.md"),
        "GITHUB_WORKSPACE": str(Path.cwd()),
    }


def test_scan_in_github_actions(
    cli: Cli, fake_engine: Callable[..., Any], tmp_path: Path
) -> None:
    spec = Path("openapi.yaml")
    spec.write_text(SPEC_YAML, encoding="utf-8")
    fake_engine(
        make_result(
            findings=[make_finding(Severity.HIGH)], spec_source=str(spec.resolve())
        )
    )
    env = _github_env(tmp_path)
    result = cli("scan", "-t", TARGET, "--no-llm", "--quiet", "--json-output", env=env)
    assert result.exit_code == 0
    assert "::error file=openapi.yaml,line=10,title=Chaos Kitten%3A" in result.stderr
    assert "::error" not in result.stdout  # stdout holds only the JSON summary
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert "Chaos Kitten security report" in summary


def test_no_github_summary_flag(
    cli: Cli, fake_engine: Callable[..., Any], tmp_path: Path
) -> None:
    fake_engine(make_result(findings=[make_finding()]))
    env = _github_env(tmp_path)
    result = cli(
        "scan", "-t", TARGET, "--no-llm", "--quiet", "--no-github-summary", env=env
    )
    assert result.exit_code == 0
    assert "::error" in result.stderr  # annotations are still printed
    assert not Path(env["GITHUB_STEP_SUMMARY"]).exists()


def test_no_annotations_outside_github(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(make_result(findings=[make_finding()]))
    result = cli("scan", "-t", TARGET, "--no-llm", "--quiet")
    assert "::error" not in result.stderr


# ------------------------------------------- workflow-command injection guard


def _command_lines(text: str) -> list[str]:
    """Lines the Actions runner would treat as workflow commands."""
    return [
        line
        for line in re.split(r"\r\n|\r|\n", text)
        if line.lstrip().startswith("::") or "##[" in line
    ]


def test_neutralize_workflow_commands() -> None:
    for line in (
        "::error title=x::pwned",
        "   ::stop-commands::deadbeef",
        "\t::warning::x",
        "::",
        "see ##[error]legacy",
        "##[group]x",
    ):
        out = neutralize_workflow_commands(line)
        assert _command_lines(out) == [], out
        assert out.replace("\u200b", "") == line  # nothing but the break added
    for line in ("plain text", "a :: b", "x::y", ":", "# heading", "##"):
        assert neutralize_workflow_commands(line) == line
    # mid-line: only the legacy marker is special
    assert neutralize_workflow_commands("::x", line_start=False) == "::x"


def test_guard_rewrites_lines_split_across_writes() -> None:
    raw = io.StringIO()
    guard = WorkflowCommandGuard(raw)  # type: ignore[arg-type]
    for chunk in (
        "ok line\n",
        ":",
        ":error::split\n",
        "  #",
        "#[warning]legacy\r",
        "\n::notice::after crlf\r",
        "::debug::after cr\n",
        "text then ",
        "::not a command\n",
        "prompt> ",
    ):
        guard.write(chunk)
    guard.flush()
    assert raw.getvalue().endswith("prompt> ")  # flush writes a partial line
    guard.write(":")
    guard.flush()  # a trailing ':' could still start a command: held back
    assert raw.getvalue().endswith("prompt> ")
    guard.write(":x\n:")
    guard.drain()
    text = raw.getvalue()
    assert _command_lines(text) == [], text
    assert text.replace("\u200b", "") == (
        "ok line\n::error::split\n  ##[warning]legacy\r\n::notice::after crlf\r"
        "::debug::after cr\ntext then ::not a command\nprompt> ::x\n:"
    )
    assert "text then ::not a command" in text  # mid-line text is untouched


def test_guard_std_streams_restores_the_streams() -> None:
    before = (sys.stdout, sys.stderr)
    restore = guard_std_streams()
    try:
        assert isinstance(sys.stdout, WorkflowCommandGuard)
        assert isinstance(sys.stderr, WorkflowCommandGuard)
        assert guard_std_streams  # nested calls do not double-wrap
        nested = guard_std_streams()
        nested()
        assert isinstance(sys.stdout, WorkflowCommandGuard)
    finally:
        restore()
    assert (sys.stdout, sys.stderr) == before


#: Target-controlled text: a server error message, a wrapped long line, a title.
_INJECTED_ERROR = (
    "MCP server said: boom\n::error title=INJECTED::pwned\r::stop-commands::deadbeef"
)
_WRAPPED_ERROR = "x" * 185 + " ::warning::wrapped by the console ##[error]legacy"


def _assert_no_injected_commands(text: str) -> None:
    for line in _command_lines(text):
        # only the real annotations remain, with every value escaped
        assert line.startswith(("::error ", "::warning ", "::notice ")), line
        assert "title=Chaos Kitten%3A" in line, line
        assert "##[" not in line


@pytest.mark.parametrize(
    "extra", [(), ("--quiet", "--json-output"), ("--json-output",)]
)
def test_target_text_cannot_issue_workflow_commands(
    cli: Cli,
    fake_engine: Callable[..., Any],
    tmp_path: Path,
    extra: tuple[str, ...],
) -> None:
    evil = make_finding(Severity.HIGH, title="T\n::error::from a title ##[group]x")
    fake_engine(
        make_result(
            status=ScanStatus.INCOMPLETE,
            findings=[evil],
            errors=[_INJECTED_ERROR, _WRAPPED_ERROR],
        )
    )
    env = _github_env(tmp_path)
    result = cli("scan", "-t", TARGET, "--no-llm", *extra, env=env)
    assert result.exit_code == ExitCode.INCOMPLETE, result.stderr
    _assert_no_injected_commands(result.stdout)
    _assert_no_injected_commands(result.stderr)
    assert "INJECTED" in result.stdout + result.stderr  # shown, not executed
    assert "::error " in result.stderr  # the real annotation is still printed
    if "--json-output" in extra:
        lines = result.stdout.splitlines()
        assert len(lines) == 1, result.stdout
        summary = json.loads(lines[0])
        assert summary["status"] == "incomplete"
        # the JSON keeps the exact text (escaped, not altered by the guard)
        assert summary["errors"] == [_INJECTED_ERROR, _WRAPPED_ERROR]
        assert "\u200b" not in result.stdout


def test_streams_are_left_alone_outside_github(
    cli: Cli, fake_engine: Callable[..., Any]
) -> None:
    fake_engine(make_result(errors=[_INJECTED_ERROR]))
    result = cli("scan", "-t", TARGET, "--no-llm")
    assert "\u200b" not in result.stdout + result.stderr
