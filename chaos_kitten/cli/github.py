"""GitHub Actions integration: workflow-command annotations and the job summary.

Active when ``$GITHUB_ACTIONS == "true"``:

* one ``::error`` / ``::warning`` / ``::notice`` annotation per finding
  (critical/high, medium/low, info), at most :data:`MAX_ANNOTATIONS`, pointing
  at the operation in the spec file when the spec is a local file inside the
  workspace;
* the Markdown report appended to ``$GITHUB_STEP_SUMMARY`` (unless
  ``--no-github-summary``).

Annotations are written to **stderr**: stdout is reserved for
``--json-output`` (the composite action redirects it to a file), and the
runner processes workflow commands on both streams. Every value is escaped
with the toolkit's rules (``%``, CR, LF; plus ``:`` and ``,`` in properties),
so text from the target cannot inject other workflow commands.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, Final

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


def is_github_actions(env: Mapping[str, str] | None = None) -> bool:
    environ = os.environ if env is None else env
    return environ.get("GITHUB_ACTIONS", "").strip().lower() == "true"


def escape_data(value: str) -> str:
    """Escape a workflow-command message (``%``, CR, LF)."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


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
) -> list[str]:
    """The workflow-command lines for ``result`` (most severe findings first)."""
    findings = sorted(
        result.findings, key=lambda f: (-f.severity.rank, -f.confidence.rank)
    )
    out: list[str] = []
    for finding in findings[:limit]:
        props = [
            f"title={escape_property('Chaos Kitten: ' + clean(finding.title, 120, single_line=True))}"
        ]
        if spec_file:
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
    written = build_annotations(result, spec_file=spec_file, spec_lines=lines)
    for line in written:
        stream.write(line + "\n")
    stream.flush()
    return len(written)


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
    "annotation_level",
    "build_annotations",
    "append_step_summary",
    "emit_annotations",
    "escape_data",
    "escape_property",
    "is_github_actions",
    "operation_line",
    "spec_location",
    "workspace_relative",
]
