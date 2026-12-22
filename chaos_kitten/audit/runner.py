"""Run the audit over a folder or a file."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone
from pathlib import Path

from chaos_kitten._version import __version__
from chaos_kitten.audit.configs import check_config
from chaos_kitten.audit.files import AgentFile, find_agent_files
from chaos_kitten.audit.rules import Hit, build_findings
from chaos_kitten.audit.text import check_instructions, check_script
from chaos_kitten.engine.paths import new_scan_id
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanResult, ScanStatus


def _check(file: AgentFile) -> tuple[list[Hit], str | None]:
    if file.kind == "config":
        return check_config(file.path, file.text)
    if file.kind == "script":
        return check_script(file.text), None
    return check_instructions(file.text), None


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


def audit_path(root: Path) -> ScanResult:
    """Check the agent files of ``root`` (a folder or one file).

    Reads files only. ``stats.endpoints`` counts the files that were checked.

    Raises:
        FileNotFoundError: ``root`` does not exist.
    """
    root = root.expanduser()
    if not root.exists():
        raise FileNotFoundError(f"{root} does not exist")
    started = datetime.now(timezone.utc)
    clock = time.monotonic()
    files, warnings = find_agent_files(root)
    prefix = _shown_folder(root)
    findings: list[Finding] = []
    for file in files:
        hits, problem = _check(file)
        if problem:
            warnings.append(f"{file.path} was not fully checked: {problem}")
        shown = f"{prefix.rstrip('/')}/{file.path}" if prefix else file.path
        findings += build_findings(file.path, hits, source=shown)
    findings.sort(
        key=lambda f: (-f.severity.rank, -f.confidence.rank, f.path or "", f.rule_id)
    )
    result = ScanResult(
        id=new_scan_id(started),
        kind="audit",
        status=ScanStatus.COMPLETED,
        target=root.resolve().name if str(root) == os.curdir else str(root),
        started_at=started,
        finished_at=datetime.now(timezone.utc),
        tool_version=__version__,
        findings=findings,
        warnings=warnings,
    )
    result.stats.endpoints = len(files)
    result.stats.findings = len(findings)
    result.stats.by_severity = result.counts()
    result.stats.duration_s = time.monotonic() - clock
    return result


__all__ = ["audit_path"]
