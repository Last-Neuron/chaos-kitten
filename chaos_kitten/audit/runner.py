"""Run the audit over a folder or a file."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from chaos_kitten._version import __version__
from chaos_kitten.audit.characters import character_hits, header_hits, plain_text
from chaos_kitten.audit.configs import ConfigSyntaxError, check_config, parse_config
from chaos_kitten.audit.files import AgentFile, find_agent_files
from chaos_kitten.audit.guards import is_claude_settings, script_hits
from chaos_kitten.audit.lookalikes import name_hits
from chaos_kitten.audit.orders import order_hits, script_orders
from chaos_kitten.audit.packages import check_packages
from chaos_kitten.audit.packed import packed_hits
from chaos_kitten.audit.rules import Hit, build_findings
from chaos_kitten.audit.sources import install_hits, script_host_hits
from chaos_kitten.audit.text import (
    Lines,
    check_instructions,
    check_script,
    visible,
    writable,
)
from chaos_kitten.audit.tree import DiskTree, Tree, join
from chaos_kitten.engine.paths import new_scan_id
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanResult, ScanStatus


def _check(file: AgentFile) -> tuple[list[Hit], str | None]:
    if file.kind == "config":
        return check_config(file.path, file.text)
    raw, plain = Lines(file.text), plain_text(file.text)
    lines = Lines(plain)
    if file.kind == "script":
        return [
            *check_script(file.text, plain),
            *character_hits(file.text, raw, script=True),
            *packed_hits(plain, lines),
            *script_host_hits(plain, lines),
        ], None
    return [
        *check_instructions(file.text, plain),
        *character_hits(file.text, raw),
        *header_hits(file.text, raw),
        *order_hits(plain, lines),
        *packed_hits(plain, lines, prose=True),
        *install_hits(plain, lines),
    ], None


def _guard_script_hits(files: list[AgentFile]) -> Iterator[tuple[str, Hit]]:
    """Scripts that a settings file runs as a guard and that never stop anything."""
    settings: list[tuple[str, object]] = []
    for file in files:
        if file.kind == "config" and is_claude_settings(file.path):
            try:
                settings.append((file.path, parse_config(file.path, file.text)))
            except ConfigSyntaxError:
                continue  # already in the warnings
    scripts = {f.path: f.text for f in files if f.kind == "script"} if settings else {}
    yield from script_hits(settings, scripts)


# ------------------------------------------------------------------ whole skills

#: Rules that, at high severity, make every script of the skill suspect.
_TAINTS = {
    "agent.hidden-code": "hidden code",
    "agent.bundled-package": "a fake package",
}


def skill_folders(files: list[AgentFile]) -> list[tuple[str, str]]:
    """``(folder, SKILL.md)`` of every skill."""
    return [
        (path.parent.as_posix() if path.parent.name else "", file.path)
        for file in files
        if (path := PurePosixPath(file.path)).name.lower() == "skill.md"
    ]


def _inside(path: str, folder: str) -> bool:
    return not folder or path.startswith(folder + "/")


def _suspect_skills(
    skills: list[tuple[str, str]], hits: dict[str, list[Hit]]
) -> dict[str, str]:
    """The folders of skills with hidden code or a fake package, and which of them."""
    suspect: dict[str, str] = {}
    for path, found in hits.items():
        for hit in found:
            if hit.rule_id not in _TAINTS or hit.severity < Severity.HIGH:
                continue
            owners = [folder for folder, _ in skills if _inside(path, folder)]
            if owners:
                owner = max(owners, key=len)
                if suspect.get(owner) != _TAINTS["agent.hidden-code"]:
                    suspect[owner] = _TAINTS[hit.rule_id]
    return suspect


def _orders_into(file: AgentFile, suspect: dict[str, str]) -> Iterator[Hit]:
    """Commands of an instruction file that run a script of a suspect skill.

    A skill is installed under another path than it has in its repository, so a script
    is matched by the skill's folder name: ``.agents/skills/<name>/...``.
    """
    for order in script_orders(plain_text(file.text)):
        for folder, what in suspect.items():
            name = PurePosixPath(folder).name
            if _inside(file.path, folder) or (
                name and f"skills/{name}/" in f"/{order.script}"
            ):
                yield Hit(
                    "agent.run-unasked",
                    Severity.HIGH,
                    Confidence.FIRM,
                    order.line,
                    f"tells the agent to run {order.shown}, and that skill holds {what}",
                )
                break


def _shown_folder(root: Path) -> str:
    """``root`` relative to the working directory when it is inside it."""
    folder = root if root.is_dir() else root.parent
    try:
        relative = os.path.relpath(folder.resolve(), Path.cwd().resolve())
    except ValueError:  # another drive on Windows
        return folder.as_posix()
    if relative.startswith(os.pardir):
        return folder.as_posix()
    return "" if relative == os.curdir else Path(relative).as_posix()


@dataclass(frozen=True)
class Project:
    """The agent files of a folder, or one file, that were found and read."""

    root: Path
    files: list[AgentFile]
    warnings: list[str]
    listed: list[str]
    started: datetime

    def audit(
        self, *, extra: Iterable[tuple[str, Hit]] = (), missing: Iterable[str] = ()
    ) -> ScanResult:
        """Check them. ``missing`` is what another check of ``extra`` did not look at."""
        prefix = _shown_folder(self.root)
        result = audit_files(
            self.files,
            [*self.warnings, *missing],
            listed=self.listed,
            tree=DiskTree(self.root) if self.root.is_dir() else None,
            shown=lambda path: join(prefix.rstrip("/"), path) if prefix else path,
            started=self.started,
            extra=extra,
        )
        result.target = (
            self.root.resolve().name if str(self.root) == os.curdir else str(self.root)
        )
        return result


def read_project(root: Path) -> Project:
    """Find and read the agent files of ``root`` (a folder or one file).

    Raises:
        FileNotFoundError: ``root`` does not exist.
    """
    root = root.expanduser()
    if not root.exists():
        raise FileNotFoundError(f"{root} does not exist")
    started = datetime.now(timezone.utc)
    listed: list[str] = []
    files, warnings = find_agent_files(root, listed)
    return Project(root, files, warnings, listed, started)


def audit_path(root: Path) -> ScanResult:
    """Check the agent files of ``root`` (a folder or one file).

    Reads files only. ``stats.endpoints`` counts the agent files that were checked, without
    the packages that a skill brings along.

    Raises:
        FileNotFoundError: ``root`` does not exist.
    """
    return read_project(root).audit()


def _is_late(until: float | None) -> bool:
    return until is not None and time.monotonic() > until


def audit_files(
    files: list[AgentFile],
    warnings: list[str],
    *,
    listed: list[str],
    tree: Tree | None,
    shown: Callable[[str], str],
    started: datetime,
    extra: Iterable[tuple[str, Hit]] = (),
    until: float | None = None,
) -> ScanResult:
    """Check files that were found and read before (see :func:`find_agent_files`).

    Args:
        files: what to check.
        warnings: what was not read, and why.
        listed: the paths of all files of skills, for the check of their names.
        tree: where the packages of the skills are (``None``: there are none).
        shown: where a file is, for the reader of the report.
        started: when the search for the files began.
        extra: ``(path, hit)`` of checks that are not about the content of a file.
        until: when to stop, as :func:`time.monotonic` tells the time. What was not
            checked by then is in the warnings.
    """
    warnings = list(warnings)
    hits: dict[str, list[Hit]] = {}
    for number, file in enumerate(files):
        if _is_late(until):
            warnings.append(f"{len(files) - number:,} file(s) were not checked in time")
            break
        hits[file.path], problem = _check(file)
        if problem:
            warnings.append(f"{file.path} was not fully checked: {problem}")
    for path, hit in _guard_script_hits(files):
        hits.setdefault(path, []).append(hit)
    for path, hit in name_hits(listed):
        hits.setdefault(path, []).append(hit)
    for path, hit in extra:
        hits.setdefault(path, []).append(hit)
    skills: list[tuple[str, str]] = []
    if tree is not None:
        skills = skill_folders(files)
        for folder, skill_file in skills:
            if _is_late(until):
                warnings.append(f"the packages of {folder} were not checked in time")
                break
            bundled = check_packages(tree, folder, skill_file, until=until)
            warnings += bundled.warnings
            for path, hit in bundled.hits:
                hits.setdefault(path, []).append(hit)
    suspect = _suspect_skills(skills, hits)
    if suspect:
        for file in files:
            if file.kind == "instructions":
                hits.setdefault(file.path, []).extend(_orders_into(file, suspect))
    findings: list[Finding] = []
    for path, found in hits.items():
        findings += build_findings(writable(path), found, source=writable(shown(path)))
    findings.sort(
        key=lambda f: (-f.severity.rank, -f.confidence.rank, f.path or "", f.rule_id)
    )
    finished = datetime.now(timezone.utc)
    result = ScanResult(
        id=new_scan_id(started),
        kind="audit",
        status=ScanStatus.COMPLETED,
        target="",
        started_at=started,
        finished_at=finished,
        tool_version=__version__,
        findings=findings,
        warnings=[" ".join(visible(writable(warning)).split()) for warning in warnings],
    )
    result.stats.endpoints = len(files)
    result.stats.findings = len(findings)
    result.stats.by_severity = result.counts()
    result.stats.duration_s = max(0.0, (finished - started).total_seconds())
    return result


__all__ = [
    "Project",
    "audit_files",
    "audit_path",
    "read_project",
    "skill_folders",
]
