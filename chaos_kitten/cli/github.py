"""GitHub Actions integration: workflow-command annotations and the job summary.

Active when ``$GITHUB_ACTIONS == "true"``:

* one ``::error`` / ``::warning`` / ``::notice`` annotation per finding
  (critical/high, medium/low, info), at most :data:`MAX_ANNOTATIONS`, pointing
  at the line of an audited file, or at the operation in the spec file when the
  spec is a local file inside the workspace;
* one ``::error`` / ``::warning`` / ``::notice`` annotation per finding that is
  not accepted (critical/high, medium/low, info), at most :data:`MAX_ANNOTATIONS`, pointing
  at the operation in the spec file when the spec is a local file inside the
  workspace;
* the Markdown report appended to ``$GITHUB_STEP_SUMMARY`` (unless
  ``--no-github-summary``).

Annotations are written to **stderr**: stdout is reserved for
``--json-output`` (the composite action redirects it to a file), and the
runner processes workflow commands on both streams. Every value is escaped
with the toolkit's rules (``%``, CR, LF; plus ``:`` and ``,`` in properties),
so text from the target cannot inject other workflow commands.

Everything else the CLI prints can contain target-controlled text (error
messages, titles, paths), and Rich wraps long lines, so any physical line
could start with it. :func:`guard_std_streams` therefore routes ``stdout``
and ``stderr`` through :class:`WorkflowCommandGuard` for the whole command:
a line whose first non-blank characters are ``::`` (a workflow command) and
any ``##[`` (the legacy syntax, recognised anywhere in a line) get a zero-width
space inserted, which the runner does not treat as whitespace. Only the real
annotations bypass it (:func:`unguarded`).
"""

from __future__ import annotations

import logging
import os
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO, Any, Final

from chaos_kitten.cli._text import clean
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding, location_label, mcp_location
from chaos_kitten.models.scan import ScanResult

logger = logging.getLogger(__name__)

#: GitHub shows at most 10 errors/warnings per step anyway; more is noise.
MAX_ANNOTATIONS: Final = 50
_MAX_SPEC_BYTES: Final = 10 * 1024 * 1024

_LEVELS: Final = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "warning",
    Severity.INFO: "notice",
}


#: Breaks a workflow-command marker: U+200B is invisible in the log and is
#: not whitespace for the runner (``TrimStart`` keeps it).
_BREAK: Final = "\u200b"
#: The runner reads lines split at CR, LF or CR LF.
_LINE_BREAKS: Final = re.compile(r"(\r\n|\r|\n)")
_LEGACY_MARKER: Final = "##["
#: Characters held back at a flush: they could become ``::`` / ``##[`` with
#: the next write.
_HOLD_BACK: Final = ":#"


def is_github_actions(env: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if env is None else env
    return environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"


def escape_data(value: str) -> str:
    """Escape a workflow-command message (``%``, CR, LF).

    The legacy ``##[`` marker is broken as well (see
    :func:`neutralize_workflow_commands`): an annotation line must never be
    readable as another command.
    """
    escaped = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return escaped.replace(_LEGACY_MARKER, "##" + _BREAK + "[")


def escape_property(value: str) -> str:
    """Escape a workflow-command property value (adds ``:`` and ``,``)."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def annotation_level(severity: Severity) -> str:
    return _LEVELS.get(severity, "warning")


def workspace_relative(path: Path, env: Mapping[str, str] | None = None) -> str | None:
    """``path`` relative to ``$GITHUB_WORKSPACE`` (or the cwd), ``None`` if outside."""
    environ = os.environ if env is None else env
    root = Path(environ.get("GITHUB_WORKSPACE") or os.getcwd()).resolve()
    try:
        return path.expanduser().resolve().relative_to(root).as_posix()
    except (ValueError, OSError):
        return None


def operation_line(
    lines: Sequence[str], method: str | None, path: str | None
) -> int | None:
    """1-based line of ``path`` → ``method`` in an OpenAPI document (YAML or JSON)."""
    if not lines or not path:
        return None
    key = re.compile(r"^\s*[\"']?" + re.escape(path) + r"[\"']?\s*:")
    for i, line in enumerate(lines):
        if not key.match(line):
            continue
        if method:
            indent = len(line) - len(line.lstrip())
            op = re.compile(r"^\s*[\"']?" + re.escape(method.lower()) + r"[\"']?\s*:")
            for j in range(i + 1, min(len(lines), i + 400)):
                candidate = lines[j]
                stripped = candidate.lstrip()
                if (
                    stripped
                    and len(candidate) - len(stripped) <= indent
                    and stripped[:1] in "/\"'"
                ):
                    break  # the next path at the same level
                if op.match(candidate):
                    return j + 1
        return i + 1
    return None


def _message(finding: Finding) -> str:
    where = location_label(finding.method, finding.path)
    _, tool, parameter = mcp_location(finding.path, finding.parameter)
    parts = [clean(finding.title, 200, single_line=True)]
    if where:
        parts.append(f"on {clean(where, 200, single_line=True)}")
    if parameter:
        kind = "argument" if tool else "parameter"
        parts.append(f"({kind} {clean(parameter, 80, single_line=True)})")
    text = " ".join(parts)
    text += f". Rule {finding.rule_id}, {finding.severity.value} severity, {finding.confidence.value} confidence."
    description = (finding.description or "").strip().splitlines()
    if description:
        text += " " + clean(description[0], 300, single_line=True)
    return text


def build_annotations(
    result: ScanResult,
    *,
    spec_file: str | None = None,
    spec_lines: Sequence[str] = (),
    limit: int = MAX_ANNOTATIONS,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """The workflow-command lines for ``result`` (most severe findings first)."""
    findings = sorted(
        (f for f in result.findings if f.accepted is None),
        key=lambda f: (-f.severity.rank, -f.confidence.rank),
    )
    out: list[str] = []
    for finding in findings[:limit]:
        props = [
            f"title={escape_property('Chaos Kitten: ' + clean(finding.title, 120, single_line=True))}"
        ]
        if finding.source is not None:
            file = workspace_relative(Path(finding.source.file), env)
            if file is not None:
                props.insert(0, f"file={escape_property(file)}")
                props.insert(1, f"line={finding.source.line}")
        elif spec_file:
            props.insert(0, f"file={escape_property(spec_file)}")
            line = operation_line(spec_lines, finding.method, finding.path)
            if line is not None:
                props.insert(1, f"line={line}")
        out.append(
            f"::{annotation_level(finding.severity)} {','.join(props)}::{escape_data(_message(finding))}"
        )
    hidden = len(findings) - limit
    if hidden > 0:
        out.append(
            "::notice title=Chaos Kitten::"
            + escape_data(
                f"{hidden} more finding(s) are not annotated; see the reports."
            )
        )
    return out


def spec_location(
    result: ScanResult, env: Mapping[str, str] | None = None
) -> tuple[str | None, list[str]]:
    """The annotation ``file`` for the scanned spec and its lines (local files only)."""
    source = result.spec_source
    if not source or "://" in source or source.startswith("introspection:"):
        return None, []
    path = Path(source)
    relative = workspace_relative(path, env)
    if relative is None:
        return None, []
    try:
        if path.stat().st_size > _MAX_SPEC_BYTES:
            return relative, []
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return relative, []
    return relative, lines


def emit_annotations(
    result: ScanResult, stream: IO[str], env: Mapping[str, str] | None = None
) -> int:
    """Write the annotations for ``result`` to ``stream``; returns how many."""
    spec_file, lines = spec_location(result, env)
    written = build_annotations(result, spec_file=spec_file, spec_lines=lines, env=env)
    for line in written:
        stream.write(line + "\n")
    stream.flush()
    return len(written)


def neutralize_workflow_commands(line: str, *, line_start: bool = True) -> str:
    """``line`` (no line breaks) with every workflow-command marker broken.

    ``line_start`` says whether ``line`` begins a physical line (or follows
    only blanks on it); then a leading ``::`` after optional whitespace is
    broken. ``##[`` is broken wherever it appears.
    """
    out = line.replace(_LEGACY_MARKER, "##" + _BREAK + "[")
    if line_start:
        body = out.lstrip()
        if body.startswith("::"):
            cut = len(out) - len(body)
            out = out[:cut] + ":" + _BREAK + out[cut + 1 :]
    return out


class WorkflowCommandGuard:
    """A text stream wrapper that never lets a workflow command through.

    Complete lines are rewritten with :func:`neutralize_workflow_commands`
    as they are written; a partial line is written at :meth:`flush` (a
    prompt), except a trailing ``:`` / ``#`` that the next write could turn
    into a marker. Every other attribute (``isatty``, ``encoding``,
    ``fileno`` …) is the wrapped stream's.
    """

    def __init__(self, raw: IO[str]) -> None:
        self.raw = raw
        self._pending = ""
        #: Whether what was already written of the current line is blank.
        self._blank = True

    def write(self, text: str) -> int:
        pending = self._pending + text
        # A trailing CR may be the first half of a CR LF: keep it pending.
        end = len(pending) - 1 if pending.endswith("\r") else len(pending)
        last = max(pending.rfind("\n", 0, end), pending.rfind("\r", 0, end))
        self._pending = pending[last + 1 :]
        if last >= 0:
            self._emit(pending[: last + 1])
        return len(text)

    def _emit(self, text: str) -> None:
        if not text:
            return
        parts = _LINE_BREAKS.split(text)
        out: list[str] = []
        for index, part in enumerate(parts):
            if index % 2:  # a line break
                out.append(part)
                self._blank = True
                continue
            if not part:
                continue
            out.append(neutralize_workflow_commands(part, line_start=self._blank))
            self._blank = self._blank and not part.strip()
        self.raw.write("".join(out))

    def flush(self) -> None:
        pending = self._pending
        if pending and not pending.endswith("\r"):
            keep = len(pending) - len(pending.rstrip(_HOLD_BACK))
            keep = min(keep, 2)
            self._pending = pending[len(pending) - keep :] if keep else ""
            self._emit(pending[: len(pending) - keep])
        self.raw.flush()

    def drain(self) -> None:
        """Write everything still pending (end of output) and flush."""
        pending, self._pending = self._pending, ""
        self._emit(pending)
        self.raw.flush()

    def writelines(self, lines: Sequence[str]) -> None:
        for line in lines:
            self.write(line)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw, name)


def guard_std_streams() -> Callable[[], None]:
    """Route ``sys.stdout`` / ``sys.stderr`` through :class:`WorkflowCommandGuard`.

    Returns the function that drains the guards and restores the streams.
    Rich consoles and ``logging`` resolve the streams lazily, so everything
    printed meanwhile goes through the guards.
    """
    installed: list[tuple[str, IO[str], WorkflowCommandGuard]] = []
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is None or isinstance(stream, WorkflowCommandGuard):
            continue
        guard = WorkflowCommandGuard(stream)
        setattr(sys, name, guard)
        installed.append((name, stream, guard))

    def restore() -> None:
        for name, stream, guard in installed:
            try:
                guard.drain()
            except (OSError, ValueError):  # pragma: no cover - closed stream
                pass
            if getattr(sys, name, None) is guard:
                setattr(sys, name, stream)

    return restore


def unguarded(stream: IO[str]) -> IO[str]:
    """The stream under a :class:`WorkflowCommandGuard` (drained first), else ``stream``."""
    if isinstance(stream, WorkflowCommandGuard):
        stream.drain()
        return stream.raw
    return stream


def append_step_summary(
    markdown: str, env: Mapping[str, str] | None = None
) -> Path | None:
    """Append ``markdown`` to ``$GITHUB_STEP_SUMMARY``; returns the file or ``None``."""
    environ = os.environ if env is None else env
    target = environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not target:
        return None
    path = Path(target)
    try:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(markdown.rstrip("\n") + "\n\n")
    except OSError as exc:
        logger.warning("could not write the job summary to %s: %s", path, exc)
        return None
    return path


__all__ = [
    "MAX_ANNOTATIONS",
    "WorkflowCommandGuard",
    "annotation_level",
    "append_step_summary",
    "build_annotations",
    "emit_annotations",
    "escape_data",
    "escape_property",
    "guard_std_streams",
    "is_github_actions",
    "neutralize_workflow_commands",
    "operation_line",
    "spec_location",
    "unguarded",
    "workspace_relative",
]
