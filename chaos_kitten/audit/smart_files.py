"""The files of skills that no fixed check knows, for the model of ``smart-audit``.

A pattern needs to know what kind of file it looks at. A model does not: a skill can tell an
agent to follow ``steps.rst`` or to run ``setup.pl``, and it reads both.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterable
from typing import Final

from chaos_kitten.audit.files import AgentFile
from chaos_kitten.audit.runner import Project
from chaos_kitten.audit.tree import DiskTree

#: Longer ones are data as a rule. They are named, not sent.
MAX_CHARS: Final = 100_000
#: Pictures, sound, fonts, archives, office files, tables: nothing in them is an order that
#: an agent reads as text, or they cannot be read as text.
_DATA: Final = frozenset(
    ".7z .ai .avif .bin .bmp .bz2 .class .csv .db .dll .doc .docx .dylib .eot .eps "
    ".exe .flac .geojson .gif .gz .heic .ico .icns .jar .jpeg .jpg .jsonl .lcov .lock .m4a "
    ".map .mov .mp3 .mp4 .o .obj .odt .ogg .otf .parquet .pdf .pkl .png .potx .ppt .pptx "
    ".psd .pyc .rar .so .sqlite .step .stl .sum .tar .tgz .tif .tiff .tsv .ttf .wasm .wav "
    ".webm .webp .whl .woff .woff2 .xls .xlsx .xltx .xz .zip".split()
)
_ROUTINE: Final = frozenset(
    "authors codeowners copying licence license notice version .dockerignore "
    ".editorconfig .eslintignore .gitattributes .gitignore .gitkeep .keep .npmignore "
    ".nvmrc .prettierignore .python-version package-lock.json".split()
)


def more_files(project: Project) -> tuple[list[AgentFile], list[str], list[str]]:
    """``(files, too much, data)``: what else is in the skills of ``project``.

    ``files`` can be read as well. ``too much`` are paths of files that are too long or
    cannot be read. ``data`` are paths of files that are left out because of their kind.
    """
    if not project.root.is_dir():
        return [], [], []
    tree = DiskTree(project.root)
    known = {file.path for file in project.files}
    files: list[AgentFile] = []
    too_much: list[str] = []
    data: list[str] = []
    for path in dict.fromkeys(project.listed):
        if path in known:
            continue
        name = posixpath.basename(path).lower()
        if posixpath.splitext(name)[1] in _DATA or name in _ROUTINE:
            data.append(path)
            continue
        text, problem = tree.read(path)
        if text is None:
            # Without a problem it is a link. What it leads to is read under its own name.
            too_much += [path] if problem else []
        elif "\x00" in text or text.count("\ufffd") * 20 > len(text):
            data.append(path)
        elif len(text) > MAX_CHARS:
            too_much.append(path)
        else:
            files.append(AgentFile(path, "script", text))
    return files, too_much, data


def not_sent(paths: Iterable[str]) -> list[str]:
    """What to say about files that nobody reads."""
    paths = list(paths)
    if not paths:
        return []
    shown = ", ".join(paths[:3]) + (", ..." if len(paths) > 3 else "")
    return [
        f"the model did not get {len(paths)} file(s): {shown}. They are too long or cannot "
        "be read"
    ]


__all__ = ["MAX_CHARS", "more_files", "not_sent"]
