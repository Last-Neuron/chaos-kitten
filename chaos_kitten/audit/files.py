"""Find and read the files that coding agents load from a project."""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Final, Literal

from chaos_kitten.audit.lookalikes import latin
from chaos_kitten.audit.tree import (
    MAX_FILE_BYTES,
    DiskTree,
    Listing,
    Tree,
    join,
    read_text,
)

MAX_FILES: Final = 5_000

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
    if "" in skill_dirs:
        return True
    while path := path.rpartition("/")[0]:
        if path in skill_dirs:
            return True
    return False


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


def _linked_skills(tree: Tree, listing: Listing) -> Iterator[str]:
    """Skills, or whole ``skills`` folders, that are links to somewhere else.

    Installers keep one copy of a skill and link it into the folder of each agent.
    """
    parent = listing.path.rsplit("/", 1)[-1] or tree.name
    for name in listing.folders:
        path = join(listing.path, name)
        if "skills" in (name.lower(), parent.lower()) and tree.leads_out(path):
            yield path


def _one_file(path: Path) -> tuple[list[AgentFile], list[str]]:
    text, problem = read_text(path.resolve())
    if text is None:
        return [], [f"{path.name} was not checked: {problem or 'not a file'}"]
    alone = [
        f"only {path.name} was checked. Audit its folder to include the scripts and "
        "packages of the skill"
    ]
    more = path.name.lower() == _SKILL_FILE and any(
        (path.parent / name).is_dir() for name in ("scripts", "node_modules")
    )
    return [AgentFile(path.name, kind_of_file(path.name), text)], alone if more else []


def kind_of_file(name: str) -> FileKind:
    """What a file is that somebody named to be checked, whatever it is called."""
    suffix = os.path.splitext(name)[1].lower()
    return classify(name) or (
        "config"
        if suffix in (".json", ".jsonc", ".toml")
        else "script"
        if suffix in _SCRIPT_SUFFIXES
        else "instructions"
    )


def find_agent_files(
    root: Path | Tree, listed: list[str] | None = None
) -> tuple[list[AgentFile], list[str]]:
    """``(files, warnings)`` for a folder, a tree, or one file.

    A single file is checked whatever its name: as a config when it is JSON or
    TOML, as a script by its suffix, else as instructions. The paths of all files that
    belong to a skill or that agents load are added to ``listed``.
    """
    if isinstance(root, Path):
        if root.is_file():
            return _one_file(root)
        root = DiskTree(root)
    folders = list(root.walk(skip=SKIPPED_DIRS))
    linked = [path for listing in folders for path in _linked_skills(root, listing)]
    skill_dirs = frozenset(
        listing.path
        for listing in folders
        if any(name.lower() == _SKILL_FILE for name in listing.files)
    )
    files: list[AgentFile] = []
    warnings: list[str] = []
    if linked:
        shown = ", ".join(linked[:3]) + (", ..." if len(linked) > 3 else "")
        warnings.append(
            f"{len(linked)} linked skill folder(s) lead out of this one and were not "
            f"checked: {shown}. Audit the folder they point to as well"
        )
    for folder, _, names in folders:
        for name in names:
            path = join(folder, name)
            # A name that only looks like SKILL.md or AGENTS.md is read as what it
            # pretends to be.
            kind = classify(path, skill_dirs)
            if kind is None and not name.isascii():
                kind = classify(latin(path), skill_dirs)
            if listed is not None and (kind or in_skill(path, skill_dirs)):
                listed.append(path)
            if kind is None:
                continue
            if len(files) >= MAX_FILES:
                warnings.append(f"only the first {MAX_FILES} agent files were checked")
                return files, warnings
            text, problem = root.read(path)
            if text is not None:
                files.append(AgentFile(path, kind, text))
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
    "kind_of_file",
]
