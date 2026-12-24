"""Which files of a repository belong to a skill, told from its listing alone.

``chaos-kitten fetch-audit`` must not call a skill clean when something of it was not read,
so this follows links the way the system does when an installer copies a skill, and names
every file of a skill that no check looks at.

The listing comes from a stranger. Nothing in it is taken on trust, and the work is bounded.
"""

from __future__ import annotations

import posixpath
import re
from collections import deque
from collections.abc import Awaitable, Callable, Collection, Iterable, Iterator
from typing import Any, Final, Literal, NamedTuple

from chaos_kitten.audit.files import classify, find_agent_files, in_skill
from chaos_kitten.audit.lookalikes import name_hits
from chaos_kitten.audit.packages import check_packages
from chaos_kitten.audit.runner import skill_folders
from chaos_kitten.audit.tree import MAX_FILE_BYTES, Listing, MemoryTree, join
from chaos_kitten.exceptions import FetchError

Kind = Literal["file", "folder", "link", "module"]

#: More than this is not looked through. The largest of 81 public collections of skills has
#: 5,700 files, 13 folders deep.
MAX_ENTRIES: Final = 100_000
_MAX_CHOSEN: Final = 20_000
_MAX_DEPTH: Final = 60
_MAX_LINKS: Final = 200
_MAX_HOPS: Final = 20
_KINDS: Final[dict[str, Kind]] = {"10": "file", "04": "folder", "12": "link"}

#: Files that are not run and hold no text for an agent to follow, or data that a script
#: reads. No check looks at them. They are named, and the result is still complete.
_DATA: Final = frozenset(
    ".ai .avif .bmp .eps .gif .heic .ico .jpeg .jpg .png .psd .svg .tif .tiff .webp "
    ".eot .otf .ttf .woff .woff2 .flac .m4a .mov .mp3 .mp4 .ogg .wav .webm .bib .bst .cfg "
    ".cls .conf .css .csv .docx .dot .dotx .drawio .dtd .excalidraw .geojson .graphql .htm "
    ".html .ini .ipynb .json .json5 .jsonc .jsonl .lcov .less .lock .map .mmd .mplstyle .obj "
    ".odt .parquet .pdf .potx .pptx .proto .puml .sarif .scss .sha256 .sql .step .stl .sty "
    ".sum .tex .textproto .toml .tsv .xlsx .xltx .xml .xsd .yaml .yml".split()
)
_DATA_NAMES: Final = frozenset(
    "authors changelog codeowners copying licence license notice version .dockerignore "
    ".editorconfig .eslintignore .gitattributes .gitignore .gitkeep .keep .npmignore "
    ".nvmrc .prettierignore .prettierrc .python-version".split()
)
#: In a package that Node.js loads: its documentation and types, too.
_PACKAGE_DATA: Final = _DATA | {".cts", ".flow", ".md", ".mts", ".ts", ".txt"}


class Entry(NamedTuple):
    kind: Kind
    """``module`` is another repository inside this one."""
    checksum: str = ""
    size: int = 0


class Wanted(NamedTuple):
    limit: int
    """How large the file may be."""
    kind: str
    """What it is checked as."""


class Chosen(NamedTuple):
    """What belongs to the skills of an address."""

    files: dict[str, str]
    """``{path: path of its content}``. They differ below a link."""
    wanted: dict[str, Wanted]
    """The files that the audit reads."""
    data: list[str]
    """Data and pictures, which no check looks at."""
    missing: list[str]
    """Why it is not everything, one sentence each."""


def folder_of(path: str) -> str:
    return path.rpartition("/")[0]


def is_skill_file(path: str) -> bool:
    return path.rpartition("/")[2].lower() == "skill.md"


def named(one: str, more: str, paths: list[str]) -> str:
    """``"3 links were not read: a, b, c"``."""
    what = f"{one} was" if len(paths) == 1 else f"{len(paths):,} {more} were"
    return f"{what} not read: {', '.join(paths[:3])}" + (", ..." if paths[3:] else "")


def entries_of(listed: list[Any], repository: str) -> dict[str, Entry]:
    """The listing of a commit, with a folder for every path that needs one.

    Raises:
        FetchError: it has names that no checkout can have, or too many of them.
    """
    entries: dict[str, Entry] = {}
    for item in listed:
        path = item.get("path") if isinstance(item, dict) else None
        if not isinstance(path, str) or not _is_plain(path):
            raise FetchError(f"{repository} has a file name that is not plain")
        size, checksum = item.get("size"), item.get("sha")
        entries[path] = Entry(
            _KINDS.get(str(item.get("mode"))[:2], "module"),
            checksum if isinstance(checksum, str) else "",
            size if isinstance(size, int) else 0,
        )
        folder = folder_of(path)
        while folder and folder not in entries:
            entries[folder] = Entry("folder")
            folder = folder_of(folder)
        if len(entries) > MAX_ENTRIES:
            raise too_many(repository)
    return entries


def too_many(repository: str) -> FetchError:
    return FetchError(
        f"{repository} has too many files to look through",
        hint="Give the address of the folder of one skill, or clone the repository and run "
        "chaos-kitten audit on it.",
    )


def _is_plain(path: str) -> bool:
    try:
        path.encode()
    except UnicodeEncodeError:
        return False
    parts = path.split("/")
    return (
        "\0" not in path
        and len(path) <= 4_000
        and len(parts) <= _MAX_DEPTH
        and not {"", ".", ".."}.intersection(parts)
    )


# ------------------------------------------------------------------------------- names

_NAME: Final = re.compile(r"[ \t]+([\"']?)(\w[\w .-]{0,200})\1[ \t]*")
_LINE: Final = re.compile(r"([A-Za-z][\w-]*):(?=[ \t]|$)(.*)")


def slug(name: str) -> str:
    """A name as the installer compares it: ``PDF_Tools`` is ``pdf-tools``."""
    word = re.sub(r"[\s_]+", "-", name.strip().lower())
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "", word)).strip("-")


def may_be_called(text: str, skill: str) -> bool:
    """Whether a skill gives itself the name ``skill``.

    Also when that is not certain. An installer reads the header with a whole YAML parser,
    so a header counts as another name only when nothing in it can be read in two ways.
    """
    lines = text.removeprefix("\ufeff").splitlines()
    fences = [i for i, line in enumerate(lines) if line.startswith("---")]
    if not fences:
        return False
    if fences[0] != 0 or [lines[i].rstrip() for i in fences[:2]] != ["---", "---"]:
        return True
    if lines[1][:1] in (" ", "\t"):
        return True  # all keys are indented
    names: list[str] = []
    for number in range(1, fences[1]):
        line = lines[number]
        if not line.strip() or line.startswith(("- ", "#")):
            continue
        if line[0] in " \t":
            if names and lines[number - 1].lower().startswith("name:"):
                return True  # the name goes on here
            continue
        match = _LINE.fullmatch(line)
        if match is None:
            return True
        key, value = match.group(1), match.group(2).strip()
        if value[:1] in ("'", '"') and (len(value) < 2 or value[-1] != value[0]):
            return True  # a text over several lines, which can hold anything
        if key.lower() == "name":
            plain = _NAME.fullmatch(match.group(2))
            if plain is None:
                return True
            names.append(plain.group(2))
    if len(names) != 1:
        return bool(names)
    return names[0] == skill or (slug(names[0]) == slug(skill) != "")


# ------------------------------------------------------------------------ what is read


class _Asked:
    """A tree without texts that notes which files the audit asks for.

    The audit itself decides what is downloaded, so the two cannot differ.
    """

    name = ""

    def __init__(self, paths: Iterable[str]) -> None:
        self._tree = MemoryTree(dict.fromkeys(paths, b""))
        self.limits: dict[str, int] = {}

    def walk(self, start: str = "", *, skip: Collection[str] = ()) -> Iterator[Listing]:
        return self._tree.walk(start, skip=skip)

    def is_link(self, path: str) -> bool:
        return False

    def leads_out(self, path: str) -> bool:
        return False

    def read(
        self, path: str, limit: int = MAX_FILE_BYTES
    ) -> tuple[str | None, str | None]:
        text, problem = self._tree.read(path)
        if text is not None:
            self.limits[path] = limit
        return text, problem


def read_by_the_audit(paths: Iterable[str]) -> dict[str, Wanted]:
    """The files that an audit of ``paths`` reads."""
    asked = _Asked(paths)
    files, _ = find_agent_files(asked)
    for folder, skill_file in skill_folders(files):
        check_packages(asked, folder, skill_file)
    kinds = {file.path: str(file.kind) for file in files}
    return {
        path: Wanted(limit, kinds.get(path, "package"))
        for path, limit in asked.limits.items()
    }


def _is_data(path: str) -> bool:
    name = path.rpartition("/")[2].lower()
    if name == "skill.md":
        return False
    known = _PACKAGE_DATA if "node_modules" in path.split("/") else _DATA
    return name in _DATA_NAMES or posixpath.splitext(name)[1] in known


# ------------------------------------------------------------------------------- files


class Repository:
    """The listing of one commit, and what its links lead to."""

    def __init__(
        self,
        entries: dict[str, Entry],
        read_link: Callable[[str], Awaitable[str | None]],
    ) -> None:
        """``read_link`` gives the text of a link, or ``None``."""
        self.entries = entries
        self._read_link = read_link
        self._targets: dict[str, str | None] = {}
        self._inside: dict[str, list[str]] = {}
        for path in entries:
            self._inside.setdefault(folder_of(path), []).append(path)

    def kind(self, path: str | None) -> Kind | None:
        if path is None:
            return None
        entry = self.entries.get(path)
        return "folder" if path == "" else entry.kind if entry else None

    def below(self, folder: str) -> Iterator[str]:
        """Everything in a folder, at any depth. Links are listed and not followed."""
        pending = [folder]
        while pending:
            for path in self._inside.get(pending.pop(), ()):
                yield path
                if self.entries[path].kind == "folder":
                    pending.append(path)

    async def real(self, path: str) -> str | None:
        """Where ``path`` is when all links are followed, one name after the other as the
        system does it (``""``: the top folder; ``None``: not in the repository)."""
        pending = path.split("/")[::-1]
        at: list[str] = []
        hops = 0
        while pending:
            part = pending.pop()
            if part in ("", "."):
                continue
            if part == "..":
                if not at:
                    return None
                at.pop()
                continue
            here = "/".join([*at, part])
            if self.kind(here) is None:
                return None
            if self.kind(here) != "link":
                at.append(part)
                continue
            hops += 1
            target = await self._target(here)
            if hops > _MAX_HOPS or target is None or target.startswith("/"):
                return None
            pending += target.split("/")[::-1]
        return "/".join(at)

    async def _target(self, link: str) -> str | None:
        if link not in self._targets and len(self._targets) < _MAX_LINKS:
            self._targets[link] = await self._read_link(link)
        return self._targets.get(link)

    async def choose(self, folders: tuple[str, ...]) -> Chosen:
        """What belongs to the skills in ``folders``, and to the agents that work there."""
        inside = sorted({p for folder in folders for p in self.below(folder)})
        own = {path: path for path in inside if self.kind(path) == "file"}
        linked, lost, modules = await self._linked(inside, folders)
        if len(own) + len(linked) > _MAX_CHOSEN:
            raise too_many("this place")
        files = _without_copies(own, linked)
        wanted = read_by_the_audit(files)
        data, unread = _not_read(files, wanted)
        missing = []
        if lost:
            missing.append(named("a link that leads out", "links that lead out", lost))
        if modules:
            missing.append(
                named(
                    "another repository in this one",
                    "other repositories in this one",
                    modules,
                )
            )
        if unread:
            missing.append(
                named("a file that no check knows", "files that no check knows", unread)
            )
        return Chosen(files, wanted, data, missing)

    async def _linked(
        self, inside: list[str], folders: tuple[str, ...]
    ) -> tuple[dict[str, str], list[str], list[str]]:
        """``(files, lost links, other repositories)`` behind the links among ``inside``."""
        skills = frozenset(folder_of(p) for p in inside if is_skill_file(p))
        modules = [path for path in inside if self.kind(path) == "module"]
        lost: list[str] = []
        files: dict[str, str] = {}
        #: The path to show, the link itself, and the folders that are being listed.
        pending: deque[tuple[str, str, tuple[str, ...]]] = deque()
        for path in inside:
            if self.kind(path) != "link":
                continue
            if _is_loaded(path, skills):
                pending.append((path, path, _skill_around(path, skills)))
            elif "" not in folders:
                # Not for agents by its own name, but what it leads to may be a skill.
                target = await self.real(path)
                if target is not None and not any(_is_in(target, f) for f in folders):
                    pending.append((path, path, ()))
        while pending:
            path, link, listing = pending.popleft()
            target = await self.real(link)
            kind = self.kind(target)
            if target is None or kind not in ("file", "folder"):
                lost.append(path)
            elif kind == "file":
                files[path] = target
            elif target not in listing:  # else a circle, with nothing new in it
                if len(files) > _MAX_CHOSEN:
                    lost.append(path)
                    continue
                for name in self.below(target):
                    shown = join(path, name[len(target) :].lstrip("/"))
                    if self.kind(name) == "file":
                        files[shown] = name
                    elif self.kind(name) == "link":
                        pending.append((shown, name, (*listing, target)))
                    elif self.kind(name) == "module":
                        modules.append(shown)
        return files, sorted(lost), sorted(modules)

    def called(self, skill: str, texts: dict[str, str | None]) -> tuple[str, ...]:
        """The folders of the skills with this name: of the folder, or the one that the
        skill gives itself in one of ``texts``.

        The installer can pick either, so a clean skill in a folder of that name must not
        stand in for another one. All of them count.
        """
        found = {folder_of(path) for path in self.skill_files("link")}
        for path, text in texts.items():
            folder = folder_of(path)
            if (
                text is None
                or slug(folder.rpartition("/")[2]) == slug(skill) != ""
                or may_be_called(text, skill)
            ):
                found.add(folder)
        return tuple(sorted(found))

    def skill_files(self, kind: Kind) -> list[str]:
        return [
            p for p, e in self.entries.items() if e.kind == kind and is_skill_file(p)
        ]

    def modules(self) -> list[str]:
        return [path for path, entry in self.entries.items() if entry.kind == "module"]


def _is_in(path: str, folder: str) -> bool:
    return not folder or path == folder or path.startswith(folder + "/")


def _skill_around(path: str, skills: frozenset[str]) -> tuple[str, ...]:
    """The folder of the skill that ``path`` is in, or nothing."""
    folder = folder_of(path)
    while folder and folder not in skills:
        folder = folder_of(folder)
    return (folder,) if folder in skills else ()


def _is_loaded(path: str, skills: frozenset[str]) -> bool:
    """Whether an agent or an installer may load what a link at ``path`` leads to."""
    return (
        in_skill(path, skills)
        or is_skill_file(path)
        or classify(path, skills) is not None
        or any(
            part.lower() == "skills" or part.startswith(".") for part in path.split("/")
        )
    )


def _without_copies(own: dict[str, str], linked: dict[str, str]) -> dict[str, str]:
    """All files, without links to files that are checked under their own name anyway."""

    def read(chosen: dict[str, str]) -> set[tuple[str, str]]:
        wanted = read_by_the_audit(chosen)
        return {(chosen[path], what.kind) for path, what in wanted.items()}

    if not linked:
        return own
    everything = {**own, **linked}
    known = {source for source, _ in read(own)}
    odd = {path for path, _ in name_hits(list(linked))}
    makes_a_skill = {path for path in own if is_skill_file(path)}
    fewer = dict(own)
    for path, source in linked.items():
        seen = makes_a_skill if is_skill_file(path) else known
        if source not in seen or path in odd or "node_modules" in path.split("/"):
            fewer[path] = source
            seen.add(source)
    return fewer if read(fewer) >= read(everything) else everything


def _not_read(
    files: dict[str, str], wanted: dict[str, Wanted]
) -> tuple[list[str], list[str]]:
    """``(data, others)``: the files of skills that no check looks at."""
    read = {files[path] for path in wanted}
    skills = frozenset(folder_of(path) for path in files if is_skill_file(path))
    data: list[str] = []
    others: list[str] = []
    for path, source in files.items():
        if source in read:
            continue
        if path.lower().endswith("hooks/hooks.json"):
            others.append(path)  # what a plugin runs by itself
        elif in_skill(path, skills):
            (data if _is_data(path) else others).append(path)
    return data, others


__all__ = [
    "MAX_ENTRIES",
    "Chosen",
    "Entry",
    "Repository",
    "Wanted",
    "entries_of",
    "folder_of",
    "is_skill_file",
    "may_be_called",
    "named",
    "slug",
    "too_many",
]
