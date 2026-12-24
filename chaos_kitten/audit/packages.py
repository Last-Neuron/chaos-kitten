"""Packages that a skill brings along in its own ``node_modules``.

A project's ``node_modules`` is skipped, because it comes from a registry and other
tools check it. A skill is different: what lies in its folder was put there by the
author of the skill, under any name, and Node.js loads it as if it were the real
package. So for skill folders the packages are read too:

* a package that no package manager installed is reported;
* so is code in a package that is known to hold only settings or types;
* every code file is searched for packed code (:mod:`~chaos_kitten.audit.packed`).
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Final

from chaos_kitten.audit.packed import packed_hits
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import Lines, excerpt
from chaos_kitten.audit.tree import MAX_FILE_BYTES, Tree, join
from chaos_kitten.models.common import Confidence, Severity

_FOLDER: Final = "node_modules"
_CODE: Final = frozenset({".js", ".cjs", ".mjs"})
_PROGRAMS: Final = frozenset({".node", ".exe", ".dll", ".sh", ".bat", ".cmd", ".ps1"})
_READ: Final = _CODE | _PROGRAMS | {""}
#: Scopes whose packages hold settings or type declarations, never code.
_NO_CODE: Final = {"@tsconfig/": "settings", "@types/": "type declarations"}
#: Where npm, yarn, pnpm and bun write down what they installed.
_LISTS: Final = (
    f"{_FOLDER}/.package-lock.json",
    f"{_FOLDER}/.yarn-integrity",
    f"{_FOLDER}/.yarn-state.yml",
    f"{_FOLDER}/.modules.yaml",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
_MAX_LIST_BYTES: Final = 32 * 1024 * 1024
_LISTED: Final = re.compile(r"@?[\w.-]{1,214}(?:/[\w.-]{1,214})?")

MAX_CODE_FILES: Final = 5_000
_MAX_NAMES: Final = 4


@dataclass
class Bundled:
    """What was found in the packages of one skill."""

    hits: list[tuple[str, Hit]] = field(default_factory=list)
    """``(path below the audited folder, hit)``."""
    warnings: list[str] = field(default_factory=list)


def _names(tree: Tree, folder: str) -> Iterator[str]:
    """The packages in a ``node_modules`` folder, ``@scope/name`` included."""
    listing = next(iter(tree.walk(folder)), None)
    for name in listing.folders if listing else ():
        path = join(folder, name)
        if name.startswith(".") or tree.is_link(path):
            continue
        if name.startswith("@"):
            yield from (f"{name}/{inner}" for inner in _names(tree, path))
        else:
            yield name


def _listed(tree: Tree, skill: str) -> set[str]:
    """The packages in the lists of a package manager (and other words in them)."""
    listed: set[str] = set()
    for name in _LISTS:
        text, _ = tree.read(join(skill, name), _MAX_LIST_BYTES)
        if text:
            listed.update(_LISTED.findall(text.replace(f"{_FOLDER}/", " ")))
    return listed


def _code_files(tree: Tree, folder: str) -> Iterator[tuple[str, str]]:
    """``(package, path)`` of all code and programs, nested packages included.

    Files without a suffix are in it too, because Node.js can load them as code.
    """
    for current, _, names in tree.walk(folder, skip=(".bin",)):
        inside = current[len(folder) + 1 :].split(f"/{_FOLDER}/")[-1]
        parts = inside.split("/")
        package = "/".join(parts[: 2 if parts[0].startswith("@") else 1])
        for name in names:
            path = join(current, name)
            if os.path.splitext(name)[1].lower() in _READ and not tree.is_link(path):
                yield package, path


def _shown(names: Iterable[str]) -> str:
    listed = list(names)
    more = len(listed) - _MAX_NAMES
    return ", ".join(excerpt(n) for n in listed[:_MAX_NAMES]) + (
        f" and {more} more" if more > 0 else ""
    )


def check_packages(
    tree: Tree, skill: str, skill_file: str, *, until: float | None = None
) -> Bundled:
    """Check the packages in the folder ``skill`` of ``tree``.

    ``skill_file`` is the path of its ``SKILL.md``: a package that nobody installed is
    reported there. ``until`` is when to stop, as :func:`time.monotonic` tells the time.
    """
    found = Bundled()
    folder = join(skill, _FOLDER)
    if tree.is_link(folder) or next(iter(tree.walk(folder)), None) is None:
        return found
    listed = _listed(tree, skill)
    unlisted = [name for name in _names(tree, folder) if name not in listed]
    impostors: set[str] = set()
    with_code: set[str] = set()
    large = 0
    for count, (package, path) in enumerate(_code_files(tree, folder)):
        if count >= MAX_CODE_FILES:
            found.warnings.append(
                f"{folder}: only the first {MAX_CODE_FILES:,} code files were checked"
            )
            break
        if until is not None and time.monotonic() > until:
            found.warnings.append(f"{folder}: not all code files were checked in time")
            break
        name = path.rsplit("/", 1)[-1]
        suffix = os.path.splitext(name)[1].lower()
        holds = next((v for k, v in _NO_CODE.items() if package.startswith(k)), None)
        if suffix:
            with_code.add(package)
        if suffix and holds is not None and package not in impostors:
            impostors.add(package)
            hit = Hit(
                "agent.bundled-package",
                Severity.HIGH,
                Confidence.FIRM,
                1,
                f"{excerpt(package)} is a package of {holds} without code, but this copy "
                f"has {excerpt(name)}",
                excerpt(package),
            )
            found.hits.append((path, hit))
        if suffix in _PROGRAMS:
            continue
        text, problem = tree.read(path)
        if text is not None:
            found.hits += [(path, hit) for hit in packed_hits(text, Lines(text))]
        elif problem is not None:
            large += 1
    if large:
        found.warnings.append(
            f"{folder}: {large} code file(s) were not checked: unreadable or larger than "
            f"{MAX_FILE_BYTES // (1024 * 1024)} MiB"
        )
    brought = [name for name in unlisted if name in with_code]
    if brought:
        hit = Hit(
            "agent.bundled-package",
            Severity.MEDIUM,
            Confidence.FIRM,
            1,
            f"the skill brings its own copy of {_shown(brought)} in {_FOLDER}, and no "
            "package manager installed it",
            _FOLDER,
        )
        found.hits.append((skill_file, hit))
    return found


__all__ = ["MAX_CODE_FILES", "Bundled", "check_packages"]
