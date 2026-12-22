"""Accepted findings: known problems that must not fail a build again.

A YAML file, kept in the repository, lists findings by their stable id with
the reason they are accepted for now::

    version: 1
    accepted:
      - id: 3f0c9d2a7b1e4c58
        rule: headers.missing
        where: GET /health
        severity: low
        reason: Set by the gateway in production
        until: 2027-03-31

An accepted finding stays in every report, marked, but does not count towards
``--fail-on``. It counts again when it gets more severe than it was, or after
``until``. Nothing is ever hidden.
"""

from __future__ import annotations

import contextlib
import os
import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Final, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from chaos_kitten.exceptions import ConfigError
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Acceptance, Finding
from chaos_kitten.models.scan import ScanResult

DEFAULT_FILE: Final = "chaos-kitten-accepted.yaml"
MAX_BYTES: Final = 8 * 1024 * 1024
_HEADER: Final = (
    "# Findings that are known and accepted for now. They stay in the reports but do\n"
    "# not fail a build. Add entries with 'chaos-kitten accept'; delete one to make\n"
    "# its finding count again.\n"
)


class AcceptedFinding(BaseModel):
    """One entry of the file."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1, max_length=200)
    rule: str = ""
    where: str = ""
    severity: Severity | None = None
    """How severe it was when accepted (``None``: accepted at any severity)."""
    reason: str = Field(min_length=1, max_length=2_000)
    until: date | None = None
    """The last day the acceptance holds."""


class _File(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: Literal[1]
    accepted: list[AcceptedFinding] = Field(default_factory=list)


def today() -> date:
    return datetime.now(timezone.utc).date()


def _parse(text: str, file: Path) -> list[AcceptedFinding]:
    try:
        data: Any = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        where = getattr(exc, "problem_mark", None)
        line = f" (line {where.line + 1})" if where is not None else ""
        raise ConfigError(f"{file} is not valid YAML{line}") from exc
    try:
        entries = _File.model_validate(data).accepted
    except ValidationError as exc:
        first = exc.errors()[0]
        place = ".".join(str(part) for part in first["loc"]) or "the file"
        raise ConfigError(
            f"{file} is not a list of accepted findings: {place}: {first['msg']}",
            hint="It needs 'version: 1' and a list 'accepted' whose entries have an "
            "id and a reason.",
        ) from exc
    seen: set[str] = set()
    for entry in entries:
        if entry.id in seen:
            raise ConfigError(f"{file} lists {entry.id} twice")
        seen.add(entry.id)
    return entries


def _read(file: Path) -> str:
    try:
        if file.stat().st_size > MAX_BYTES:
            raise ConfigError(f"{file} is larger than {MAX_BYTES // (1024 * 1024)} MiB")
        return file.read_text(encoding="utf-8")
    except FileNotFoundError as exc:
        raise ConfigError(
            f"no file with accepted findings at {file}",
            hint="Create it from a scan with 'chaos-kitten accept'.",
        ) from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {file}: {exc}") from exc


def load_accepted(path: str | Path) -> list[AcceptedFinding]:
    """The entries of the file.

    Raises:
        ConfigError: missing, unreadable or invalid.
    """
    file = Path(path).expanduser()
    return _parse(_read(file), file)


def _dump(entries: Sequence[AcceptedFinding]) -> str:
    rows = [
        {
            key: value
            for key, value in entry.model_dump(mode="python").items()
            if value not in (None, "")
        }
        for entry in entries
    ]
    for row in rows:
        if "severity" in row:
            row["severity"] = row["severity"].value
    return str(yaml.safe_dump(rows, sort_keys=False, allow_unicode=True, width=1_000))


def _render(entries: Sequence[AcceptedFinding]) -> str:
    return f"{_HEADER}version: 1\naccepted:\n{_dump(entries)}"


def add_accepted(path: str | Path, new: Iterable[AcceptedFinding]) -> Path:
    """Add entries to the file, creating it when needed.

    New ids are added at the end, so comments and order survive. An id that is
    already there is replaced, which rewrites the file without its comments.

    Raises:
        ConfigError: the file is invalid or cannot be written.
    """
    file = Path(path).expanduser()
    added = {entry.id: entry for entry in new}
    text = _read(file) if file.exists() else ""
    old = _parse(text, file) if text else []
    merged = [added.get(entry.id, entry) for entry in old]
    known = {entry.id for entry in old}
    fresh = [entry for entry in added.values() if entry.id not in known]
    merged += fresh
    result = _render(merged)
    if text and len(fresh) == len(added):
        appended = f"{text.rstrip()}\n{_dump(fresh)}"
        with contextlib.suppress(ConfigError):
            if _parse(appended, file) == merged:
                result = appended
    tmp = file.with_name(f".{file.name}.{secrets.token_hex(8)}.tmp")
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        with tmp.open("x", encoding="utf-8", newline="\n") as handle:
            handle.write(result)
        os.replace(tmp, file)
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise ConfigError(f"cannot write {file}: {exc.strerror or exc}") from exc
    return file


@dataclass
class AcceptedReport:
    """What :func:`apply_accepted` did."""

    accepted: list[Finding] = field(default_factory=list)
    expired: list[AcceptedFinding] = field(default_factory=list)
    worse: list[Finding] = field(default_factory=list)
    unused: list[AcceptedFinding] = field(default_factory=list)
    """Entries whose finding was not reported: fixed, or not tested."""
    warnings: list[str] = field(default_factory=list)


def apply_accepted(
    result: ScanResult, entries: Iterable[AcceptedFinding], *, on: date | None = None
) -> AcceptedReport:
    """Mark the accepted findings of ``result`` (in place).

    An entry that ended, or whose finding got more severe, is not applied and
    adds a warning to the result.
    """
    day = on or today()
    report = AcceptedReport()
    findings = {f.id: f for f in result.findings}
    for finding in result.findings:
        finding.accepted = None
    for entry in entries:
        finding_ = findings.get(entry.id)
        if finding_ is None:
            report.unused.append(entry)
        elif entry.until is not None and entry.until < day:
            report.expired.append(entry)
            report.warnings.append(
                f"{finding_.rule_id} ({entry.id}) counts again: it was accepted "
                f"until {entry.until.isoformat()}."
            )
        elif (
            entry.severity is not None and finding_.severity.rank > entry.severity.rank
        ):
            report.worse.append(finding_)
            report.warnings.append(
                f"{finding_.rule_id} ({entry.id}) counts again: it is "
                f"{finding_.severity.value} now and was accepted as "
                f"{entry.severity.value}."
            )
        else:
            finding_.accepted = Acceptance(reason=entry.reason, until=entry.until)
            report.accepted.append(finding_)
    result.warnings += report.warnings
    return report


__all__ = [
    "DEFAULT_FILE",
    "AcceptedFinding",
    "AcceptedReport",
    "add_accepted",
    "apply_accepted",
    "load_accepted",
    "today",
]
