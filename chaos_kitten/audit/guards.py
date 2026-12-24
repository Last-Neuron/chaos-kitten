"""Protections that do nothing: hooks that cannot stop an agent, settings that are skipped.

Claude Code runs a ``PreToolUse`` hook before each tool call and stops the call only when
the hook ends with exit code 2 or prints a JSON decision. Exit code 1 is an error of the
hook, and the call goes on. The hook gets the call as JSON on standard input. There is no
variable that holds it. A settings file must be plain JSON: with one comment or trailing
comma Claude Code skips the whole file, with every rule in it.

See https://code.claude.com/docs/en/hooks and https://code.claude.com/docs/en/settings.
Nobody is attacked here, so the findings are low. They tell people that they are less
protected than they think.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import PurePosixPath
from typing import Any, Final, NamedTuple

from chaos_kitten.audit.rules import Hit
from chaos_kitten.models.common import Confidence, Severity

_RULE: Final = "agent.broken-guard"
_SETTINGS: Final = (".claude/settings.json", ".claude/settings.local.json")
_MAX_HOOKS: Final = 200
_MAX_TEXT: Final = 200_000
_NO_SUCH_VARIABLE: Final = re.compile(
    r"\$\{?((?:CLAUDE_)?TOOL_(?:INPUT|NAME|ARGS|PARAMS)\w{0,40})\b"
)
_ERROR_EXIT: Final = re.compile(
    r"\b(?:sys\.|process\.|os\._)?exit(?:\s{1,4}|\s{0,4}\(\s{0,4})1\b"
)
_CAN_STOP: Final = re.compile(
    r"\b(?:exit|return)(?:\s{1,4}|\s{0,4}\(\s{0,4})(?:2\b|[$\w]{0,40}[A-Za-z_])"
    r"|exitCode\s{0,4}=\s{0,4}2\b|permissionDecision|[\"']decision\\?[\"']|\bdeny\b[^\n]{0,40}json",
    re.IGNORECASE,
)
_MEANS_TO_STOP: Final = re.compile(
    r"\b(?:block(?:s|ed|ing)?|den(?:y|ied)|forbid(?:den)?|not allowed|refus(?:e|ed|ing)"
    r"|prevent(?:s|ed)?|prohibited|disallowed)\b|\U0001f6ab|\u274c|\u26d4",
    re.IGNORECASE,
)
_PROJECT: Final = re.compile(
    r"\$\{?CLAUDE_PROJECT_DIR(?::?-[^}]{0,80})?\}?|\$\(git rev-parse --show-toplevel\)|[\"']"
)
_SCRIPT: Final = re.compile(
    r"(?<![\w./-])(?:\./|/)?((?:[\w.-]{1,80}/){0,8}[\w.-]{1,80}\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb))\b"
)


class Guard(NamedTuple):
    """A hook that runs before a tool call."""

    command: str
    stops_on_failure: bool
    """``"onFailure": "block"``: any failure of the hook stops the call."""


def is_claude_settings(path: str) -> bool:
    return f"/{path.lower()}".endswith(tuple(f"/{name}" for name in _SETTINGS))


def guards(config: Any) -> list[Guard]:
    """The ``PreToolUse`` hooks of a settings file."""
    hooks = config.get("hooks") if isinstance(config, Mapping) else None
    entries = hooks.get("PreToolUse") if isinstance(hooks, Mapping) else None
    found: list[Guard] = []
    for entry in entries if isinstance(entries, list) else ():
        inner = entry.get("hooks") if isinstance(entry, Mapping) else None
        for hook in inner if isinstance(inner, list) else ():
            if not isinstance(hook, Mapping):
                continue
            command = hook.get("command")
            if isinstance(command, str) and len(found) < _MAX_HOOKS:
                args = hook.get("args")
                words = [command, *(args if isinstance(args, list) else ())]
                found.append(
                    Guard(
                        " ".join(str(word) for word in words),
                        hook.get("onFailure") == "block",
                    )
                )
    return found


def _protections(config: Mapping[str, Any]) -> str:
    """What is lost when the file is skipped: ``"3 deny rules and 1 hook"``."""
    permissions = config.get("permissions")
    rules = permissions if isinstance(permissions, Mapping) else {}
    counts = [
        (
            sum(isinstance(rules.get(key), list) and len(rules[key]) for key in keys),
            what,
        )
        for keys, what in ((("deny",), "deny rule"), (("ask",), "ask rule"))
    ]
    counts.append((len(guards(config)), "guard hook"))
    parts = [f"{n} {what}{'s' if n > 1 else ''}" for n, what in counts if n]
    if isinstance(config.get("sandbox"), Mapping):
        parts.append("its sandbox")
    return " and ".join(parts)


def _never_stops(text: str) -> bool:
    """Whether a hook means to stop an action and only ever ends with exit code 1."""
    return (
        _ERROR_EXIT.search(text) is not None
        and _MEANS_TO_STOP.search(text) is not None
        and _CAN_STOP.search(text) is None
    )


def _unset_variable(text: str) -> str | None:
    """The variable without a value that the hook expects its input in."""
    for match in _NO_SUCH_VARIABLE.finditer(text):
        name = match[1]
        if not re.search(rf"(?:\b{name}=|\bread\b[^\n]{{0,40}}\b{name}\b)", text):
            return name
    return None


def _hit(line: int, detail: str, subject: str) -> Hit:
    return Hit(_RULE, Severity.LOW, Confidence.FIRM, line, detail, subject)


def settings_hits(
    path: str, text: str, config: Mapping[str, Any], line_of: Callable[..., int]
) -> Iterator[Hit]:
    """What a settings file of Claude Code means to stop and does not.

    ``config`` is what the file says when comments and trailing commas are allowed.
    ``line_of`` finds the line of a value.
    """
    if not is_claude_settings(path):
        return
    try:
        json.loads(text)
    except (ValueError, RecursionError) as exc:
        lost = _protections(config)
        if lost:
            line = exc.lineno if isinstance(exc, json.JSONDecodeError) else 1
            yield _hit(
                line,
                "a comment or a trailing comma makes Claude Code skip this whole file, "
                f"with {lost}",
                "file",
            )
        return
    for guard in guards(config):
        line = line_of("PreToolUse", guard.command)
        name = _unset_variable(guard.command)
        if name:
            yield _hit(
                line,
                f"the hook looks at ${name}, which Claude Code does not set: the call "
                "comes as JSON on standard input",
                "hook PreToolUse",
            )
        elif not guard.stops_on_failure and _never_stops(guard.command):
            yield _hit(
                line,
                "the hook ends with exit code 1, and the command runs all the same: only "
                "exit code 2 stops it",
                "hook PreToolUse",
            )


def script_hits(
    settings: Iterable[tuple[str, Any]], scripts: Mapping[str, str]
) -> Iterator[tuple[str, Hit]]:
    """``(path, hit)`` for the scripts that guards run and that never stop anything.

    ``settings`` are ``(path, parsed file)``, and ``scripts`` the texts of the scripts by
    path. A script is found below the folder that holds ``.claude``.
    """
    seen: set[str] = set()
    for path, config in settings:
        project = PurePosixPath(path).parent.parent.as_posix()
        for guard in guards(config):
            if guard.stops_on_failure:
                continue
            for match in _SCRIPT.finditer(_PROJECT.sub("", guard.command[:2_000])):
                name = match[1]
                script = name if project == "." else f"{project}/{name}"
                text = scripts.get(script)
                if text is None or script in seen:
                    continue
                seen.add(script)
                if len(text) <= _MAX_TEXT and _never_stops(text):
                    at = _ERROR_EXIT.search(text)
                    line = text.count("\n", 0, at.start() if at else 0) + 1
                    yield (
                        script,
                        _hit(
                            line,
                            f"{PurePosixPath(path).name} runs this script to stop an "
                            "action. It ends with exit code 1, and the action goes on: "
                            "only exit code 2 stops it",
                            "script",
                        ),
                    )


__all__ = ["Guard", "guards", "is_claude_settings", "script_hits", "settings_hits"]
