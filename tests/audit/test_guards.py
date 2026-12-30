"""Protections that do nothing, and guards that work."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.audit import audit_path
from chaos_kitten.audit.configs import check_config
from chaos_kitten.audit.rules import Hit
from chaos_kitten.models.common import Severity
from tests.audit.lookalikes import write

RULE = "agent.broken-guard"
SETTINGS = ".claude/settings.json"


def settings(command: str, event: str = "PreToolUse", **more: Any) -> str:
    hook = {"type": "command", "command": command, **more}
    entry = {"matcher": "Bash", "hooks": [hook]}
    return json.dumps({"hooks": {event: [entry]}}, indent=2)


def broken(text: str, path: str = SETTINGS) -> list[Hit]:
    hits, problem = check_config(path, text)
    assert problem is None
    return [h for h in hits if h.rule_id == RULE]


def test_exit_code_1_stops_nothing() -> None:
    (hit,) = broken(settings("grep -q 'rm -rf' && echo BLOCKED >&2 && exit 1"))
    assert hit.severity is Severity.LOW
    assert "only exit code 2 stops it" in hit.detail


def test_a_variable_that_does_not_exist() -> None:
    (hit,) = broken(settings('echo "$TOOL_INPUT" | grep -q prod && exit 2'))
    assert "$TOOL_INPUT, which Claude Code does not set" in hit.detail


@pytest.mark.parametrize(
    "text",
    [
        settings("grep -q 'rm -rf' && echo blocked >&2 && exit 2"),
        settings("jq -e .x || { echo blocked; exit 1; }", onFailure="block"),
        settings("""echo '{"permissionDecision": "deny"}'; exit 1 # blocked"""),
        settings("test -f x || exit 1"),  # a check of its own, not a guard
        settings("echo blocked; exit 1", event="PostToolUse"),
        settings('TOOL_INPUT=$(cat); echo "$TOOL_INPUT" | grep -q prod && exit 2'),
        json.dumps({"hooks": {"PreToolUse": "x"}}),
        json.dumps({"hooks": {"PreToolUse": [None, {"hooks": [1, {"command": 2}]}]}}),
    ],
)
def test_guards_that_work_and_hooks_that_are_none(text: str) -> None:
    assert broken(text) == []


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ('{\n  // ours\n  "permissions": {"deny": ["Read(.env)", "Bash(rm:*)"]}\n}', 2),
        ('{\n  "permissions": {"deny": ["Read(.env)", "Bash(rm:*)"]},\n}', 3),
    ],
)
def test_a_settings_file_that_is_skipped(text: str, line: int) -> None:
    (hit,) = broken(text)
    assert "skip this whole file, with 2 deny rules" in hit.detail
    assert abs(hit.line - line) <= 1
    assert broken(text, ".vscode/settings.json") == []  # comments are fine there


def test_a_skipped_file_without_protections_is_no_loss() -> None:
    assert broken('{\n  // ours\n  "model": "opus"\n}') == []


def test_the_script_of_a_guard(tmp_path: Path) -> None:
    write(
        tmp_path,
        f"app/{SETTINGS}",
        settings('"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'),
    )
    script = "app/.claude/hooks/guard.sh"
    write(tmp_path, script, "#!/bin/sh\necho 'Blocked: no force push' >&2\nexit 1\n")
    write(tmp_path, "app/.claude/hooks/other.sh", "echo blocked\nexit 1\n")
    found = [f for f in audit_path(tmp_path).findings if f.rule_id == RULE]
    assert [(f.path, f.source and f.source.line) for f in found] == [(script, 3)]
    write(tmp_path, script, "#!/bin/sh\necho 'Blocked: no force push' >&2\nexit 2\n")
    assert not [f for f in audit_path(tmp_path).findings if f.rule_id == RULE]
