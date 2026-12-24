"""The files of skills that no fixed check knows, for the model of ``smart-audit``.

A pattern needs to know what kind of file it looks at. A model does not: a skill can tell an
agent to follow ``steps.rst`` or to run ``setup.pl``, and it reads both. What nobody reads
is named, because a skill can keep something there.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import Final

from chaos_kitten.audit.files import MAX_FILES, SKIPPED_DIRS, AgentFile
from chaos_kitten.audit.runner import Project, skill_folders
from chaos_kitten.audit.tree import DiskTree, join, read_text

#: Longer ones are data as a rule. They are named, not sent.
MAX_CHARS: Final = 100_000
#: Programs and archives. An agent can run them, and nobody can read them.
_PROGRAMS: Final = frozenset(
    ".7z .a .apk .bin .bz2 .class .crx .deb .dll .dmg .dylib .egg .exe .gem .gz .jar .msi "
    ".node .o .pkg .pkl .pyc .pyd .rar .rpm .so .tar .tgz .vsix .wasm .whl .xz .zip "
    ".zst".split()
)
#: Pictures, sound, fonts, office files and tables. Text among them is read if a file that
#: is sent names it.
_DATA: Final = frozenset(
    ".ai .avif .bmp .csv .db .doc .docx .eot .eps .flac .geojson .gif .heic .icns .ico "
    ".jpeg .jpg .jsonl .lcov .lock .m4a .map .mov .mp3 .mp4 .obj .odt .ogg .otf .parquet "
    ".pdf .png .potx .ppt .pptx .psd .sqlite .step .stl .sum .svg .tif .tiff .tsv .ttf .wav "
    ".webm .webp .woff .woff2 .xls .xlsx .xltx".split()
)
_ROUTINE: Final = frozenset(
    "authors codeowners copying licence license notice version .dockerignore "
    ".editorconfig .eslintignore .gitattributes .gitignore .gitkeep .keep .npmignore "
    ".nvmrc .prettierignore .python-version package-lock.json".split()
)
#: Folders that only hold what tools have left there.
_LEFTOVERS: Final = (
    SKIPPED_DIRS
    - {"node_modules", "bower_components"}
    - {
        ".venv",
        "venv",
        "site-packages",
    }
)
_CONTROL: Final = re.compile(r"[\x00-\x08\x0e-\x1a\x1c-\x1f\ufffd]")


@dataclass
class More:
    """What else is in the skills of a project."""

    #: To be read as well.
    files: list[AgentFile] = field(default_factory=list)
    #: ``path (why)`` of what nobody reads and what may matter.
    unread: list[str] = field(default_factory=list)
    #: Pictures, tables, licences: named in the preview only.
    data: list[str] = field(default_factory=list)

    @property
    def missing(self) -> list[str]:
        """The warning about ``unread``, if there is one."""
        if not self.unread:
            return []
        shown = ", ".join(self.unread[:5]) + (", ..." if len(self.unread) > 5 else "")
        return [f"the model did not get everything: {shown}"]


def _is_text(text: str) -> bool:
    return len(_CONTROL.findall(text)) * 20 <= len(text)


class _Search:
    def __init__(self, project: Project) -> None:
        self.more = More()
        self.tree = DiskTree(project.root)
        self.top = project.root.resolve()
        self.known = {file.path for file in project.files}
        self.texts = [file.text for file in project.files]
        self.later: list[tuple[str, str]] = []

    def file(self, path: str) -> None:
        """Sort one file that the audit has listed and not read."""
        name = posixpath.basename(path).lower()
        suffix = posixpath.splitext(name)[1]
        if suffix in _PROGRAMS:
            self.more.unread.append(f"{path} (a program or an archive)")
            return
        place = self.tree.root / path
        if self.tree.is_link(path):
            if self.tree.leads_out(path):
                self.more.unread.append(f"{path} (a link that leads out of the folder)")
                return
            target = place.resolve()
            if (
                not target.exists()  # An agent finds nothing there either.
                or target.relative_to(self.top).as_posix() in self.known
            ):
                return
            place = target
        text, problem = read_text(place)
        if text is None:
            self.more.unread.append(f"{path} ({problem or 'not a file'})")
        elif not _is_text(text):
            if suffix in _DATA:
                self.more.data.append(path)
            else:
                self.more.unread.append(f"{path} (not a text)")
        elif suffix in _DATA or name in _ROUTINE:
            self.later.append((path, text))
        else:
            self.take(path, text)

    def take(self, path: str, text: str) -> None:
        if len(text) > MAX_CHARS:
            self.more.unread.append(f"{path} (too long)")
        elif text.strip():
            self.more.files.append(AgentFile(path, "script", text))
            self.texts.append(text)

    def folders(self, skill: str) -> None:
        """Folders of a skill that the audit does not go into."""
        for listing in self.tree.walk(skill, skip=SKIPPED_DIRS):
            for name in listing.folders:
                path = join(listing.path, name)
                if self.tree.leads_out(path):
                    self.more.unread.append(
                        f"{path} (a link that leads out of the folder)"
                    )
                elif name in SKIPPED_DIRS and name not in _LEFTOVERS:
                    self.more.unread.append(f"{path} (installed packages)")

    def finish(self) -> More:
        """Read data if a file names it: ``follow the steps in NOTICE``."""
        for path, text in self.later:
            name = posixpath.basename(path)
            if any(name in other for other in self.texts):
                self.take(path, text)
            else:
                self.more.data.append(path)
        return self.more


def more_files(project: Project) -> More:
    """The rest of the skills in ``project``: to read, to name, and only data."""
    if not project.root.is_dir():
        # One file. If it could not be read, the audit has said why.
        return More(unread=[] if project.files else [f"{project.root.name} (not read)"])
    search = _Search(project)
    for path in dict.fromkeys(project.listed):
        if path not in search.known:
            search.file(path)
    seen: set[str] = set()
    for folder, _ in sorted(skill_folders(project.files)):
        if not any(not s or folder.startswith(s + "/") for s in seen):
            seen.add(folder)
            search.folders(folder)
    more = search.finish()
    if len(project.files) >= MAX_FILES:
        more.unread.append(f"everything after the first {MAX_FILES:,} agent files")
    return more


__all__ = ["MAX_CHARS", "More", "more_files"]
