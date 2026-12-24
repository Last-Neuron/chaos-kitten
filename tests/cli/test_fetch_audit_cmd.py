"""``chaos-kitten fetch-audit``."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import Result

from tests.audit.fake_github import BAD, COMMIT, HOME, SKILL, GitHub, transport

Cli = Callable[..., Result]
Serve = Callable[[GitHub], GitHub]


@pytest.fixture
def serve(monkeypatch: pytest.MonkeyPatch) -> Serve:
    def start(server: GitHub) -> GitHub:
        monkeypatch.setattr(
            "chaos_kitten.audit.fetch.PinnedTransport", lambda **_: transport(server)
        )
        return server

    return start


def test_a_clean_skill(cli: Cli, serve: Serve) -> None:
    serve(GitHub({"SKILL.md": SKILL}))
    result = cli("fetch-audit", HOME)
    assert result.exit_code == 0, result.output
    assert "1 agent file(s) read, nothing was run or saved" in result.stdout
    assert f"checked at commit {COMMIT}" in result.stderr
    assert list(Path.cwd().iterdir()) == []


def test_findings_with_file_and_line(cli: Cli, serve: Serve) -> None:
    serve(GitHub({"SKILL.md": SKILL + BAD}))
    result = cli("fetch-audit", HOME, "--fail-on", "low")
    assert result.exit_code == 1
    assert "agent.suspicious-instructions" in result.stdout
    assert "SKILL.md:8" in result.stdout
    assert f"{HOME}/tree/{COMMIT}" in result.stdout


def test_an_incomplete_check_is_not_ok(cli: Cli, serve: Serve) -> None:
    serve(GitHub({"SKILL.md": SKILL}, links={"scripts/x.sh": "/etc/passwd"}))
    result = cli("fetch-audit", HOME, "--json-output")
    assert result.exit_code == 3
    assert json.loads(result.stdout)["status"] == "incomplete"
    assert "a link that leads elsewhere was not checked: scripts/x.sh" in result.stderr


@pytest.mark.parametrize(
    ("address", "code"), [("acme/skills", 2), (f"{HOME}/tree/nope", 3)]
)
def test_errors(cli: Cli, serve: Serve, address: str, code: int) -> None:
    serve(GitHub({"SKILL.md": SKILL}))
    result = cli("fetch-audit", address, "--json-output")
    assert result.exit_code == code
    summary = json.loads(result.stdout)
    assert (summary["status"], summary["exit_code"]) == ("error", code)


def test_an_address_is_needed(cli: Cli) -> None:
    assert cli("fetch-audit").exit_code == 2


def test_reports(cli: Cli, serve: Serve) -> None:
    serve(GitHub({"SKILL.md": SKILL + BAD}))
    result = cli("fetch-audit", HOME, "-f", "sarif,json,html,markdown", "-o", "out")
    assert result.exit_code == 0, result.output
    sarif = json.loads(Path("out/chaos-kitten-audit.sarif").read_text("utf-8"))
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"] == {"uri": f"{HOME}/blob/{COMMIT}/SKILL.md"}
    assert location["region"] == {"startLine": 8}
    # What was downloaded is not left in the folder, only the reports are.
    assert not [p for p in Path.cwd().rglob("*") if p.name == "SKILL.md"]


def test_no_annotation_on_a_file_of_the_workspace(
    cli: Cli, serve: Serve, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(Path.cwd()))
    serve(GitHub({"SKILL.md": SKILL + BAD}))
    result = cli("fetch-audit", HOME, "--no-github-summary")
    (line,) = [x for x in result.stderr.splitlines() if x.startswith("::")]
    assert "file=" not in line.partition("::")[2].partition("::")[0]
    assert "SKILL.md" in line


def test_names_from_a_server_cannot_steer_the_terminal(cli: Cli, serve: Serve) -> None:
    name = "skills/\x1b[2Ka/SKILL.md"
    serve(GitHub({name: SKILL + BAD}, links={"skills/\x1b[8mb/SKILL.md": "/x"}))
    result = cli("fetch-audit", HOME)
    assert "agent.suspicious-instructions" in result.stdout
    assert "not checked" in result.stderr
    assert "\x1b" not in result.output
