"""Where the audited files are: a folder on disk, or files that are only in memory.

The checks ask a tree for names and texts and do not know which one it is. A skill that
was fetched to look at it (:mod:`chaos_kitten.audit.fetch`) never touches the disk, so
nothing of it can be loaded by an agent, run by mistake or left behind.

Paths are relative to the tree and use ``/``. The folder itself is ``""``.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Collection, Iterator, Mapping
from pathlib import Path
from typing import Final, NamedTuple, Protocol

MAX_FILE_BYTES: Final = 2 * 1024 * 1024
_MAX_VISITED: Final = 500_000


class Listing(NamedTuple):
    """One folder: its path, and the names of its folders and files, sorted."""

    path: str
    folders: list[str]
    files: list[str]


class Tree(Protocol):
    """What the audit needs to know about the files it checks."""

    @property
    def name(self) -> str:
        """The name of the folder, ``""`` when it has none."""

    def walk(self, start: str = "", *, skip: Collection[str] = ()) -> Iterator[Listing]:
        """``start`` and the folders below it, without links and those named in ``skip``."""

    def read(
        self, path: str, limit: int = MAX_FILE_BYTES
    ) -> tuple[str | None, str | None]:
        """``(text, problem)`` of a file; both are ``None`` for a link."""

    def is_link(self, path: str) -> bool:
        """Whether ``path`` is a link."""

    def leads_out(self, path: str) -> bool:
        """Whether ``path`` is a link to a place that the audit does not read."""


def join(folder: str, name: str) -> str:
    return f"{folder}/{name}" if folder else name


def decode(data: bytes) -> str:
    """The text of a file; bytes that are no text become replacement characters.

    The mark of UTF-16 is not enough: a shell skips it and runs the plain text behind it,
    which would look like Chinese here. In UTF-16 every second byte of a command is zero.
    """
    marked = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    if marked and data.count(0) * 4 >= len(data):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8", "replace")


def too_large(limit: int) -> str:
    return f"larger than {limit // (1024 * 1024)} MiB"


def read_text(path: Path, limit: int = MAX_FILE_BYTES) -> tuple[str | None, str | None]:
    """``(text, problem)`` of a regular file; links and devices are not opened."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            return None, None  # the target of a link in the project is read itself
        if info.st_size > limit:
            return None, too_large(limit)
        data = path.read_bytes()
    except OSError as exc:
        return None, exc.strerror or str(exc)
    return decode(data), None


class DiskTree:
    """A folder on disk."""

    def __init__(self, root: Path) -> None:
        self.root = root

    @property
    def name(self) -> str:
        return self.root.resolve().name

    def walk(self, start: str = "", *, skip: Collection[str] = ()) -> Iterator[Listing]:
        visited = 0
        top = self.root / start if start else self.root
        for folder, dirs, names in os.walk(top, followlinks=False):
            relative = Path(folder).relative_to(self.root).as_posix()
            dirs.sort()
            # Links stay in the listing, so that a caller can ask where they lead.
            yield Listing(
                "" if relative == "." else relative, list(dirs), sorted(names)
            )
            dirs[:] = [
                d
                for d in dirs
                if d not in skip and not os.path.islink(os.path.join(folder, d))
            ]
            visited += len(names)
            if visited > _MAX_VISITED:
                return

    def read(
        self, path: str, limit: int = MAX_FILE_BYTES
    ) -> tuple[str | None, str | None]:
        return read_text(self.root / path, limit)

    def is_link(self, path: str) -> bool:
        return os.path.islink(self.root / path)

    def leads_out(self, path: str) -> bool:
        if not self.is_link(path):
            return False
        top = os.path.realpath(self.root)
        target = os.path.realpath(self.root / path)
        return target != top and not target.startswith(top.rstrip(os.sep) + os.sep)


class MemoryTree:
    """Files that are only in memory.

    ``files`` has the bytes of each path, or a few words that say why there are none.
    ``links`` are paths that are links; they are listed and never followed.
    """

    name = ""

    def __init__(
        self, files: Mapping[str, bytes | str], links: Collection[str] = ()
    ) -> None:
        self._files = dict(files)
        self._links = frozenset(links)
        self._folders: dict[str, tuple[set[str], set[str]]] = {"": (set(), set())}
        for path in [*self._files, *self._links]:
            folder, _, name = path.rpartition("/")
            self._folder(folder)[1].add(name)

    def _folder(self, path: str) -> tuple[set[str], set[str]]:
        known = self._folders.get(path)
        if known is not None:
            return known
        made = self._folders[path] = (set(), set())
        while path:
            parent, _, name = path.rpartition("/")
            complete = parent in self._folders
            self._folders.setdefault(parent, (set(), set()))[0].add(name)
            if complete:
                break
            path = parent
        return made

    def walk(self, start: str = "", *, skip: Collection[str] = ()) -> Iterator[Listing]:
        pending = [start] if start in self._folders else []
        while pending:
            path = pending.pop()
            folders, files = self._folders[path]
            yield Listing(path, sorted(folders), sorted(files))
            pending += [
                join(path, name)
                for name in sorted(folders, reverse=True)
                if name not in skip
            ]

    def read(
        self, path: str, limit: int = MAX_FILE_BYTES
    ) -> tuple[str | None, str | None]:
        data = self._files.get(path)
        if data is None:  # a link, or no such file
            return None, None if path in self._links else "no such file"
        if isinstance(data, str):
            return None, data
        if len(data) > limit:
            return None, too_large(limit)
        return decode(data), None

    def is_link(self, path: str) -> bool:
        return path in self._links

    def leads_out(self, path: str) -> bool:
        return False  # links are listed as files here, never as folders


__all__ = [
    "MAX_FILE_BYTES",
    "DiskTree",
    "Listing",
    "MemoryTree",
    "Tree",
    "decode",
    "join",
    "read_text",
    "too_large",
]
