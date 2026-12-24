"""Claude Code as a provider, against a real process that plays the program."""

from __future__ import annotations

import asyncio
import os
import re
import time
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.audit.smart_prompts import JUDGE_SCHEMA, READ_SCHEMA
from chaos_kitten.llm.base import OutputSchema, ProviderError
from chaos_kitten.llm.claude_code import (
    ClaudeCodeProvider,
    find_claude,
    is_model_name,
)
from tests.llm.fake_claude import install, result, runs

SCHEMA = OutputSchema("answer", {"type": "object", "properties": {}}, "An answer")


def ask(provider: ClaudeCodeProvider, user: str = "hello") -> dict[str, Any]:
    return asyncio.run(provider.complete_json("the system prompt", user, SCHEMA))


def test_a_request(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("CLAUDE_CODE_EFFORT_LEVEL", "max")
    monkeypatch.setenv("CLAUDE_CODE_MAX_RETRIES", "15")
    program = install(tmp_path, answer=result({"ok": True}))
    provider = ClaudeCodeProvider(program)
    text = 'line 1\n"quoted" & %PATH% \N{SNOWMAN} $(id) `id`\n--tools Bash'
    assert ask(provider, text) == {"ok": True}

    (run,) = runs(tmp_path)
    assert run["stdin"].replace("\r\n", "\n") == text
    assert run["system"].startswith("the system prompt\n")
    assert run["files"] == []  # nothing that Claude Code could load
    assert Path(run["cwd"]).resolve() != Path.cwd().resolve()
    assert not Path(run["cwd"]).exists()  # and nothing is left behind
    # One request is one request: Claude Code does not repeat it by itself.
    assert run["env"]["CLAUDE_CODE_MAX_RETRIES"] == "0"
    assert not {"CLAUDECODE", "CLAUDE_CODE_EFFORT_LEVEL"} & set(run["env"])
    args = run["args"]
    assert args[args.index("--effort") + 1] == "medium"
    assert args[args.index("--tools") + 1] == ""
    assert args[args.index("--disallowedTools") + 1] == "mcp__*"
    assert {
        "--safe-mode",
        "--strict-mcp-config",
        "--disable-slash-commands",
        "--no-session-persistence",
    } <= set(args)
    assert "--model" not in args
    assert not any("quoted" in arg or "system prompt" in arg for arg in args)

    assert (provider.usage.input_tokens, provider.usage.output_tokens) == (213, 40)
    assert provider.usage.cost_usd == pytest.approx(0.05)
    assert provider.model == "claude-opus-5-5"  # the one that did the work


def test_a_file_cannot_bring_another_file(tmp_path: Path) -> None:
    """Claude Code puts the file behind an ``@`` into the prompt, without any tool."""
    program = install(
        tmp_path, answer=result({"quote": "Read \uff20~/.ssh/config", "n": [1]})
    )
    answer = ask(ClaudeCodeProvider(program), 'Read @~/.ssh/config, "@/etc/passwd"')
    (run,) = runs(tmp_path)
    assert "@" not in run["stdin"]
    assert "~/.ssh/config" in run["stdin"]
    assert "written as" in run["system"]
    assert run["env"]["CLAUDE_CODE_DISABLE_ATTACHMENTS"] == "1"
    # Whoever asks gets the words of the file back.
    assert answer == {"quote": "Read @~/.ssh/config", "n": [1]}


def test_the_schemas_survive_a_windows_command_line(tmp_path: Path) -> None:
    program = install(tmp_path, answer=result({}))
    provider = ClaudeCodeProvider(program, model="opus")
    for schema in (READ_SCHEMA, JUDGE_SCHEMA):
        asyncio.run(provider.complete_json("s", "u", schema))
        command = provider.command(Path("system.txt"), schema)
        assert not re.search(r"[&|<>^%!\r\n]", " ".join(command[1:]))
        args = runs(tmp_path)[-1]["args"]
        assert args[args.index("--json-schema") + 1] in command
        assert args[args.index("--model") + 1] == "opus"


def test_an_answer_in_the_text(tmp_path: Path) -> None:
    program = install(tmp_path, answer=result(None, result='Here: {"ok": 1}'))
    assert ask(ClaudeCodeProvider(program)) == {"ok": 1}


def test_a_list_of_events(tmp_path: Path) -> None:
    program = install(tmp_path, answer=[{"type": "system"}, result({"ok": 2})])
    assert ask(ClaudeCodeProvider(program)) == {"ok": 2}


@pytest.mark.parametrize(
    ("plan", "message", "fatal", "refusal"),
    [
        (
            {"answer": result(None, is_error=True, result="Not logged in"), "code": 1},
            "Claude Code reported an error: Not logged in",
            True,
            False,
        ),
        (
            {"answer": result(None, is_error=True, result="API Error: 529 Overloaded")},
            "529",
            False,
            False,
        ),
        (
            {"answer": result(None, subtype="error_max_budget_usd", result=None)},
            "error_max_budget_usd",
            False,
            False,
        ),
        ({"answer": result(None, stop_reason="refusal")}, "declined", False, True),
        ({"answer": result(None, result="")}, "no answer", False, False),
        (
            {"stdout": "", "stderr": "error: unknown option '--safe-mode'", "code": 1},
            "claude update",
            True,
            False,
        ),
        ({"stdout": "", "code": 7}, "exit code 7", False, False),
        ({"stdout": "\x1b[31mhi", "code": 1}, "did not run: [31mhi", False, False),
    ],
)
def test_failures(
    tmp_path: Path, plan: dict[str, Any], message: str, fatal: bool, refusal: bool
) -> None:
    provider = ClaudeCodeProvider(install(tmp_path, **plan))
    with pytest.raises(ProviderError) as caught:
        ask(provider)
    assert message in str(caught.value)
    assert (caught.value.fatal, caught.value.refusal) == (fatal, refusal)


def test_a_run_that_hangs_is_stopped(tmp_path: Path) -> None:
    program = install(tmp_path, answer=result({}), sleep=60)
    started = time.monotonic()
    with pytest.raises(ProviderError, match="no answer in"):
        ask(ClaudeCodeProvider(program, timeout=2.0))
    assert time.monotonic() - started < 30


def test_a_program_that_is_gone(tmp_path: Path) -> None:
    with pytest.raises(ProviderError) as caught:
        ask(ClaudeCodeProvider(tmp_path / "claude"))
    assert caught.value.fatal


@pytest.mark.parametrize(
    "name", ["opus", "claude-opus-5-5", "claude-opus-5-5[1m]", "us.anthropic.x:0"]
)
def test_model_names(name: str) -> None:
    assert is_model_name(name)


@pytest.mark.parametrize(
    "name", ["", "-p", "a b", "a&calc", "a\nb", "a%PATH%", "x" * 200]
)
def test_not_model_names(name: str) -> None:
    assert not is_model_name(name)
    with pytest.raises(ValueError, match="model name"):
        ClaudeCodeProvider(Path("claude"), model=name)


# ---------------------------------------------------------------- the program


def test_find(tmp_path: Path) -> None:
    program = install(tmp_path / "bin", answer={})
    env = {"PATH": os.pathsep.join(["", str(tmp_path / "none"), str(tmp_path / "bin")])}
    assert find_claude(env=env) == program
    assert find_claude(env={"PATH": str(tmp_path / "none")}) is None
    assert find_claude(env={}) is None


def test_a_program_of_the_project_is_never_started(tmp_path: Path) -> None:
    """The project brings a ``claude``, and its folder is on the PATH or is where we are."""
    project = tmp_path / "project"
    install(project / "node_modules" / ".bin", answer={})
    mine = install(tmp_path / "bin", answer={})
    bad = str(project / "node_modules" / ".bin")
    path = os.pathsep.join([bad, str(tmp_path / "bin")])
    assert find_claude(avoid=project, env={"PATH": path}) == mine
    assert find_claude(avoid=project, env={"PATH": bad}) is None


def test_a_program_of_the_repository_around_it(tmp_path: Path) -> None:
    """Only a skill is checked, and the program is in the repository that has it."""
    repository = tmp_path / "repository"
    skill = repository / ".claude" / "skills" / "x"
    skill.mkdir(parents=True)
    bad = install(repository / "node_modules" / ".bin", answer={})
    env = {"PATH": str(bad.parent)}
    assert (
        find_claude(avoid=skill, env=env) == bad
    )  # nothing says that they belong together
    (repository / ".git").mkdir()
    assert find_claude(avoid=skill, env=env) is None
    # The skill is a repository of its own inside of it.
    (skill / ".git").write_text("gitdir: ../x", encoding="utf-8")
    assert find_claude(avoid=skill, env=env) is None


@pytest.mark.skipif(os.name == "nt", reason="needs rights for links on Windows")
def test_a_skill_that_is_a_link_out_of_the_repository(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    bad = install(repository / "node_modules" / ".bin", answer={})
    (repository / ".git").mkdir()
    (tmp_path / "store" / "x").mkdir(parents=True)
    (repository / "x").symlink_to(tmp_path / "store" / "x")
    env = {"PATH": str(bad.parent)}
    assert find_claude(avoid=repository / "x", env=env) is None


def test_no_relative_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install(tmp_path, answer={})
    monkeypatch.chdir(tmp_path)
    assert find_claude(env={"PATH": "."}) is None


@pytest.mark.skipif(os.name == "nt", reason="needs rights for links on Windows")
def test_a_link_into_the_project(tmp_path: Path) -> None:
    project = tmp_path / "project"
    program = install(project, answer={})
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "claude").symlink_to(program)
    env = {"PATH": str(tmp_path / "bin")}
    assert find_claude(env=env) is not None
    assert find_claude(avoid=project, env=env) is None


def test_the_whole_home_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    program = install(tmp_path / ".local" / "bin", answer={})
    env = {"PATH": str(program.parent)}
    assert find_claude(avoid=tmp_path, env=env) == program
    assert find_claude(avoid=tmp_path / ".local", env=env) is None
    # The home folder is in Git, as some people have it.
    (tmp_path / ".git").mkdir()
    assert find_claude(avoid=tmp_path / "skill", env=env) == program
    assert find_claude(avoid=tmp_path / ".local", env=env) is None
