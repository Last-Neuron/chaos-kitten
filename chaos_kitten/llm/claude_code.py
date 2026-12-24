"""Claude Code as a provider, for people who have it and no API key.

Every request is one run of the ``claude`` program that is on the computer already, with
the sign-in it has. The prompts quote files that strangers wrote, so the run gets nothing
that such a file could use:

* no tools at all, neither its own nor those of MCP servers, so there is nothing to talk
  it into: it can only answer;
* it starts in a new, empty folder, without skills, plugins, hooks, MCP servers and memory
  files. A checked project's settings and ``CLAUDE.md`` are never loaded;
* the prompt goes in through standard input and a file, never through the command line;
* ``@path`` in a prompt makes Claude Code add that file of the computer to it, and tools
  have nothing to do with that. It is switched off, and no ``@`` gets there anyway;
* the session is not saved, and the answer is read as JSON and checked like any other.

A version that does not know one of these switches refuses to start, and so does the check.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import signal
import subprocess
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from chaos_kitten.llm.base import (
    OutputSchema,
    ProviderError,
    Usage,
    parse_json_object,
)
from chaos_kitten.llm.prompts import clean_text

__all__ = ["ClaudeCodeProvider", "find_claude", "is_model_name"]

#: What one request may cost at most, by Claude Code's own estimate. A request needs a few
#: cents. This only stops a run that went wrong.
MAX_USD: Final = "3"
_SWITCHES: Final = (
    "--print",
    "--output-format",
    "json",
    "--safe-mode",
    "--strict-mcp-config",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--no-chrome",
    "--max-budget-usd",
    MAX_USD,
    "--effort",
    "medium",
    "--tools",
    "",
    "--disallowedTools",
    "mcp__*",
)
#: What a run does not take over: that it was started inside of a session of Claude Code,
#: and settings that go before the ones below.
_NOT_TAKEN_OVER: Final = frozenset(
    {"CLAUDECODE", "CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_RETRY_WATCHDOG"}
)
_SETTINGS: Final = {
    # Without it a file that says "@~/.ssh/config" gets that file into the prompt.
    "CLAUDE_CODE_DISABLE_ATTACHMENTS": "1",
    # Whoever asks counts the requests and repeats a failed one.
    "CLAUDE_CODE_MAX_RETRIES": "0",
    "MAX_STRUCTURED_OUTPUT_RETRIES": "1",
}
#: The at sign for a prompt: another character, which starts nothing.
_AT: Final = "\uff20"
_ABOUT_AT: Final = f'\n\nEvery at sign in the files is written as "{_AT}". We did that, not the author.'
_MODEL: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]{0,127}")
#: Failures that the next request would meet again.
_LASTING: Final = re.compile(
    r"\b(?:log ?in|logged|sign(?:ed)?[ -]?in|authenticat\w*|unauthorized|api key|oauth|"
    r"credits?|billing|usage limit|session limit|weekly limit|hit your|organization|"
    r"unknown option|not found|may not exist|issue with the selected model)\b",
    re.IGNORECASE,
)


def is_model_name(name: str) -> bool:
    """Whether ``name`` can be a model. It becomes a part of a command line."""
    return _MODEL.fullmatch(name) is not None


def _inside(path: Path, folder: Path) -> bool:
    return path == folder or folder in path.parents


def _project_of(folder: Path) -> list[Path]:
    """``folder`` and every repository around it: where it is, and where a link to it is.

    Not the whole home folder, checked or kept in Git: that is where programs are.
    """
    home = Path.home().resolve()
    here = Path(os.path.abspath(folder))
    places = [folder.resolve(), here]
    for start in (folder.resolve(), here):
        places += [p for p in (start, *start.parents) if (p / ".git").exists()]
    return [p for p in map(Path.resolve, places) if not _inside(home, p)]


def find_claude(
    *,
    avoid: Path | None = None,
    env: Mapping[str, str] | None = None,
    windows: bool = os.name == "nt",
) -> Path | None:
    """The ``claude`` program on the ``PATH``.

    ``avoid`` is the folder that is checked. A program in it, or in the repository around
    it, belongs to the project and is never started, whatever its name is. For the same
    reason the working directory, where Windows looks first, is not searched.
    """
    env = os.environ if env is None else env
    names = ("claude.exe", "claude.cmd") if windows else ("claude",)
    project = _project_of(avoid) if avoid is not None else []
    for entry in env.get("PATH", "").split(os.pathsep):
        place = Path(entry.strip('"'))
        if not entry or not place.is_absolute():
            continue
        for name in names:
            program = place / name
            try:
                if not program.is_file() or not os.access(program, os.X_OK):
                    continue
                where = (place.resolve(), program.resolve())
            except OSError:
                continue
            if not any(_inside(p, folder) for p in where for folder in project):
                return program
    return None


class ClaudeCodeProvider:
    """``complete_json`` over ``claude --print``."""

    name = "claude-code"

    def __init__(
        self, program: Path, *, model: str | None = None, timeout: float = 300.0
    ) -> None:
        if model is not None and not is_model_name(model):
            raise ValueError(f"not a model name: {model!r}")
        self.program = program
        self._asked_for = model
        #: Without a wish it is the model that the person has set in Claude Code. The first
        #: answer says which one that is.
        self.model = model or ""
        self.timeout = timeout
        self.usage = Usage()

    async def aclose(self) -> None:
        """Nothing stays open between requests."""

    def command(self, system_file: Path, schema: OutputSchema) -> list[str]:
        """What is started. Nothing in it comes from a checked file."""
        words = [
            str(self.program),
            *_SWITCHES,
            "--system-prompt-file",
            str(system_file),
            "--json-schema",
            json.dumps(schema.schema, separators=(",", ":")),
        ]
        return [*words, "--model", self._asked_for] if self._asked_for else words

    async def complete_json(
        self, system: str, user: str, schema: OutputSchema
    ) -> dict[str, Any]:
        # On Windows a program that was just stopped can hold its folder for a moment.
        with tempfile.TemporaryDirectory(
            prefix="chaos-kitten-", ignore_cleanup_errors=True
        ) as folder:
            system_file = Path(folder) / "system.txt"
            system_file.write_text(system + _ABOUT_AT, encoding="utf-8")
            empty = Path(folder) / "empty"
            empty.mkdir()
            code, out, err = await self._run(
                self.command(system_file, schema), user.replace("@", _AT), empty
            )
        return {k: _with_at(v) for k, v in self._answer(code, out, err).items()}

    async def _run(
        self, command: list[str], text: str, folder: Path
    ) -> tuple[int, bytes, bytes]:
        env = {k: v for k, v in os.environ.items() if k not in _NOT_TAKEN_OVER}
        env.update(_SETTINGS)
        options: dict[str, Any] = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}  # type: ignore[attr-defined,unused-ignore]
            if os.name == "nt"
            else {"start_new_session": True}
        )
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=folder,
                env=env,
                **options,
            )
        except OSError as exc:
            raise ProviderError(
                f"Claude Code could not be started ({type(exc).__name__})", fatal=True
            ) from exc
        try:
            out, err = await asyncio.wait_for(
                process.communicate(text.encode("utf-8", "replace")), self.timeout
            )
        except asyncio.TimeoutError as exc:
            raise ProviderError(
                f"Claude Code gave no answer in {self.timeout:.0f} seconds"
            ) from exc
        finally:
            if process.returncode is None:
                await _stop(process)
        return process.returncode or 0, out, err

    def _answer(self, code: int, out: bytes, err: bytes) -> dict[str, Any]:
        payload = _payload(out)
        if payload is None:
            said = _short(err) or _short(out) or f"exit code {code}"
            if "unknown option" in said:
                said += ". Update it with `claude update`"
            raise ProviderError(
                f"Claude Code did not run: {said}", fatal=bool(_LASTING.search(said))
            )
        self._count_usage(payload)
        result = payload.get("result")
        if payload.get("stop_reason") == "refusal":
            raise ProviderError("the model declined the request", refusal=True)
        if payload.get("is_error") or payload.get("subtype", "success") != "success":
            said = _short(result) or _short(payload.get("subtype")) or "no reason given"
            raise ProviderError(
                f"Claude Code reported an error: {said}",
                fatal=bool(_LASTING.search(said)),
            )
        structured = payload.get("structured_output")
        if isinstance(structured, dict):
            return structured
        if isinstance(result, str) and result.strip():
            return parse_json_object(result)
        raise ProviderError("the model returned no answer")

    def _count_usage(self, payload: dict[str, Any]) -> None:
        used = payload.get("usage")
        used = used if isinstance(used, dict) else {}
        for name in (
            "input_tokens",
            "cache_creation_input_tokens",
            "cache_read_input_tokens",
        ):
            self.usage.add(used.get(name), 0)
        self.usage.add(0, used.get("output_tokens"), payload.get("total_cost_usd"))
        models = payload.get("modelUsage")
        if not self.model and isinstance(models, dict) and models:
            self.model = _short(max(models, key=lambda name: _cost(models[name])))


def _with_at(value: Any) -> Any:
    """An answer with real at signs, as in the files."""
    if isinstance(value, str):
        return value.replace(_AT, "@")
    if isinstance(value, list):
        return [_with_at(v) for v in value]
    if isinstance(value, dict):
        return {k: _with_at(v) for k, v in value.items()}
    return value


def _cost(entry: object) -> float:
    value = entry.get("costUSD") if isinstance(entry, dict) else None
    return float(value) if isinstance(value, (int, float)) else 0.0


def _payload(out: bytes) -> dict[str, Any] | None:
    """The result of a run: one object, or the last one of a list of events."""
    try:
        value = json.loads(out.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None
    if isinstance(value, list):
        results = [
            v for v in value if isinstance(v, dict) and v.get("type") == "result"
        ]
        value = results[-1] if results else None
    return value if isinstance(value, dict) else None


def _short(text: object) -> str:
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not isinstance(text, str):
        return ""
    line = " ".join(clean_text(text).split())
    return line if len(line) <= 200 else line[:200] + "..."


async def _stop(process: asyncio.subprocess.Process) -> None:
    """Stop a run with everything it started (``claude.cmd`` starts Node.js)."""
    with contextlib.suppress(OSError):
        if os.name == "nt":
            killer = await asyncio.create_subprocess_exec(
                str(Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32"))
                + r"\taskkill.exe",
                "/T",
                "/F",
                "/PID",
                str(process.pid),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            await killer.wait()
        else:
            os.killpg(process.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        process.kill()
    await process.wait()
