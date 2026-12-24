"""Find and read the files that coding agents load from a project."""

from __future__ import annotations

import os
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Final, Literal

from chaos_kitten.audit.lookalikes import latin

MAX_FILE_BYTES: Final = 2 * 1024 * 1024
MAX_FILES: Final = 5_000
_MAX_VISITED: Final = 500_000

FileKind = Literal["instructions", "script", "config"]

#: Folders whose content is installed or generated, not part of the project.
SKIPPED_DIRS: Final = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".mypy_cache",
        ".next",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "bower_components",
        "node_modules",
        "site-packages",
        "venv",
    }
)

#: Instruction files, matched on the path below the audited folder (lower case).
#: ``*`` also matches ``/``.
_INSTRUCTIONS: Final = (
    "agents.md",
    "agents.override.md",
    "claude.md",
    "claude.local.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".clinerules/*.md",
    ".cursor/rules/*.mdc",
    ".cursor/rules/*.md",
    ".cursor/commands/*.md",
    ".windsurf/rules/*.md",
    ".github/copilot-instructions.md",
    ".github/instructions/*.md",
    ".github/prompts/*.md",
    ".github/agents/*.md",
    ".github/chatmodes/*.md",
    ".claude/commands/*.md",
    ".claude/agents/*.md",
    ".claude/rules/*.md",
    ".claude/output-styles/*.md",
    ".gemini/commands/*.toml",
    ".codex/prompts/*.md",
)
_CONFIGS: Final = (
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    ".claude.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/settings.json",
    ".vscode/settings.json",
    ".vscode/tasks.json",
    ".codex/config.toml",
    ".cursor/hooks.json",
    "skills-lock.json",
    ".skill-lock.json",
)
_SCRIPT_SUFFIXES: Final = frozenset(
    {".bash", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ps1", ".py", ".rb", ".sh", ".ts"}
    | {".zsh", ".jsx", ".tsx", ".mts", ".cts"}
)
#: Files of a skill without a suffix that are not scripts. Any other one may be:
#: Node.js runs ``require('./presets')`` from a file named ``presets``.
_NOT_SCRIPTS: Final = frozenset(
    {
        "license",
        "licence",
        "copying",
        "notice",
        "authors",
        "readme",
        "changelog",
        "version",
    }
    | {"makefile", "dockerfile", "containerfile", "codeowners"}
)
_SKILL_FILE: Final = "skill.md"
#: Folders of skills and hooks: their scripts are run by agents.
_SCRIPT_DIRS: Final = (".claude/hooks/", ".cursor/hooks/", ".gemini/hooks/")


@dataclass(frozen=True)
class AgentFile:
    """One file to check; ``path`` is relative to the audited folder."""

    path: str
    kind: FileKind
    text: str


def _matches(path: str, patterns: tuple[str, ...]) -> bool:
    lower = path.lower()
    return any(
        fnmatchcase(lower, pattern) or fnmatchcase(lower, f"*/{pattern}")
        for pattern in patterns
    )


def in_skill(path: str, skill_dirs: frozenset[str]) -> bool:
    """Whether ``path`` is below a folder that holds a ``SKILL.md``."""
    return any(d == "" or path.startswith(d + "/") for d in skill_dirs)


def classify(path: str, skill_dirs: frozenset[str] = frozenset()) -> FileKind | None:
    """What an agent uses the file ``path`` for (``None``: nothing).

    ``skill_dirs`` are the folders that hold a ``SKILL.md``: everything in them
    belongs to that skill.
    """
    if _matches(path, _CONFIGS):
        return "config"
    name = path.rsplit("/", 1)[-1].lower()
    if name == _SKILL_FILE or _matches(path, _INSTRUCTIONS):
        return "instructions"
    of_skill = in_skill(path, skill_dirs)
    suffix = os.path.splitext(name)[1]
    if of_skill and suffix in (".md", ".txt"):
        return "instructions"
    if (
        of_skill
        and not suffix
        and not name.startswith(".")
        and name not in _NOT_SCRIPTS
    ):
        return "script"
    if suffix in _SCRIPT_SUFFIXES and (
        of_skill or any(f"/{d}" in f"/{path.lower()}" for d in _SCRIPT_DIRS)
    ):
        return "script"
    return None


def _links_out(root: Path, folder: str, dirs: list[str]) -> Iterator[str]:
    """Skills, or whole ``skills`` folders, that are links out of ``root``.

    Installers keep one copy of a skill and link it into the folder of each agent.
    """
    top = os.path.realpath(root)
    for name in dirs:
        path = os.path.join(folder, name)
        if "skills" not in (name.lower(), os.path.basename(folder).lower()):
            continue
        if not os.path.islink(path):
            continue
        target = os.path.realpath(path)
        if target != top and not target.startswith(top.rstrip(os.sep) + os.sep):
            yield Path(path).relative_to(root).as_posix()


def _walk(root: Path, linked: list[str]) -> Iterator[tuple[str, list[str]]]:
    """``(folder relative to root, file names)``, sorted, without links.

    Skills that are links out of ``root`` are added to ``linked``.
    """
    visited = 0
    for folder, dirs, names in os.walk(root, followlinks=False):
        linked += _links_out(root, folder, sorted(dirs))
        dirs[:] = sorted(
            d
            for d in dirs
            if d not in SKIPPED_DIRS and not os.path.islink(os.path.join(folder, d))
        )
        relative = Path(folder).relative_to(root).as_posix()
        yield ("" if relative == "." else relative), sorted(names)
        visited += len(names)
        if visited > _MAX_VISITED:
            return


def read_text(path: Path, limit: int = MAX_FILE_BYTES) -> tuple[str | None, str | None]:
    """``(text, problem)`` of a regular file; links and devices are not opened."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            return None, None  # the target of a link in the project is read itself
        if info.st_size > limit:
            return None, f"larger than {limit // (1024 * 1024)} MiB"
        data = path.read_bytes()
    except OSError as exc:
        return None, exc.strerror or str(exc)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace"), None
    return data.decode("utf-8", "replace"), None


def find_agent_files(
    root: Path, listed: list[str] | None = None
) -> tuple[list[AgentFile], list[str]]:
    """``(files, warnings)`` for a folder, or for one file.

    A single file is checked whatever its name: as a config when it is JSON or
    TOML, as a script by its suffix, else as instructions. The paths of all files that
    belong to a skill or that agents load are added to ``listed``.
    """
    if root.is_file():
        text, problem = read_text(root.resolve())
        if text is None:
            return [], [f"{root.name} was not checked: {problem or 'not a file'}"]
        suffix = root.suffix.lower()
        kind: FileKind = (
            "config"
            if suffix in (".json", ".jsonc", ".toml")
            else "script"
            if suffix in _SCRIPT_SUFFIXES
            else "instructions"
        )
        alone = [
            f"only {root.name} was checked. Audit its folder to include the scripts and "
            "packages of the skill"
        ]
        more = root.name.lower() == _SKILL_FILE and any(
            (root.parent / name).is_dir() for name in ("scripts", "node_modules")
        )
        file = AgentFile(root.name, classify(root.name) or kind, text)
        return [file], alone if more else []

    linked: list[str] = []
    listing = list(_walk(root, linked))
    skill_dirs = frozenset(
        folder
        for folder, names in listing
        if any(n.lower() == _SKILL_FILE for n in names)
    )
    files: list[AgentFile] = []
    warnings: list[str] = []
    if linked:
        shown = ", ".join(linked[:3]) + (", ..." if len(linked) > 3 else "")
        warnings.append(
            f"{len(linked)} linked skill folder(s) lead out of this one and were not "
            f"checked: {shown}. Audit the folder they point to as well"
        )
    for folder, names in listing:
        for name in names:
            path = f"{folder}/{name}" if folder else name
            # A name that only looks like SKILL.md or AGENTS.md is read as what it
            # pretends to be.
            kind_ = classify(path, skill_dirs)
            if kind_ is None and not name.isascii():
                kind_ = classify(latin(path), skill_dirs)
            if listed is not None and (kind_ or in_skill(path, skill_dirs)):
                listed.append(path)
            if kind_ is None:
                continue
            if len(files) >= MAX_FILES:
                warnings.append(f"only the first {MAX_FILES} agent files were checked")
                return files, warnings
            text, problem = read_text(root / path)
            if text is not None:
                files.append(AgentFile(path, kind_, text))
            elif problem is not None:
                warnings.append(f"{path} was not checked: {problem}")
    return files, warnings


__all__ = [
    "MAX_FILES",
    "MAX_FILE_BYTES",
    "SKIPPED_DIRS",
    "AgentFile",
    "FileKind",
    "classify",
    "find_agent_files",
    "in_skill",
    "read_text",
]
