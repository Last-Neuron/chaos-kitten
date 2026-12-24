"""``chaos-kitten fetch-audit``: check a skill at its web address, before installing it.

``chaos-kitten audit`` uses no network, and this module is the reason that it can keep
saying so: only the command that has "fetch" in its name comes here.

Everything that comes back is treated as hostile:

* the address is ``https`` on the usual port, without a password, and its server is on the
  public internet. The address that was checked is the one that is connected to, so a name
  cannot lead to the own machine or network (:mod:`chaos_kitten.http.pinning`);
* a redirect to another server is not followed. The person is told where it leads;
* no cookie, token, proxy setting or ``.netrc`` entry is used;
* only files that the audit reads are fetched, as text, with limits on size, number and
  time. An archive is never opened;
* files stay in memory. Nothing is written to the disk, installed or run;
* what could not be read is named, and the result is then incomplete, not clean.

On GitHub the address is first tied to one commit. All files come from that commit, each is
compared with the checksum in its listing, and the report names the commit, because the
same address can hold something else a minute later.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import posixpath
import re
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final, NamedTuple
from urllib.parse import quote, unquote, urljoin

import anyio
import httpx

from chaos_kitten._version import __version__
from chaos_kitten.audit.characters import character_hits, plain_text
from chaos_kitten.audit.files import (
    SKIPPED_DIRS,
    AgentFile,
    classify,
    find_agent_files,
    in_skill,
    kind_of_file,
)
from chaos_kitten.audit.orders import script_orders
from chaos_kitten.audit.packages import check_packages
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.runner import audit_files, skill_folders
from chaos_kitten.audit.sources import address_hit
from chaos_kitten.audit.text import FRONTMATTER, Lines, excerpt
from chaos_kitten.audit.tree import (
    MAX_FILE_BYTES,
    Listing,
    MemoryTree,
    decode,
    too_large,
)
from chaos_kitten.exceptions import AddressError, FetchError
from chaos_kitten.http.pinning import PinnedTransport, Resolver, blocked_reason
from chaos_kitten.http.scope import same_origin
from chaos_kitten.models.scan import ScanResult, ScanStatus

#: Limits of one audit.
MAX_FILES: Final = 1_000
MAX_TOTAL_BYTES: Final = 20 * 1024 * 1024
MAX_SECONDS: Final = 90.0
_MAX_LISTING_BYTES: Final = 16 * 1024 * 1024
_REQUEST_SECONDS: Final = 20.0
_MAX_REDIRECTS: Final = 3
_AT_ONCE: Final = 8
_MAX_LINKS: Final = 100
_MAX_LINKED: Final = 10_000
_MAX_ADDRESS: Final = 2_000

_API: Final = "https://api.github.com/repos"
_RAW: Final = "https://raw.githubusercontent.com"
_REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})
_OWNER: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPO: Final = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_LOOKS_LIKE_COMMIT: Final = re.compile(r"[0-9a-fA-F]{7,64}")
_PAGE: Final = re.compile(
    r"\s{0,200}(?:<!--.{0,2000}?-->\s{0,200})?<(?:!doctype|html)\b", re.I | re.S
)
_LFS: Final = b"version https://git-lfs.github.com/spec/"
_WAYS: Final = (
    "Give the https:// address of a GitHub repository or a folder in it, of a skill on "
    "skills.sh, or of one text file such as https://example.com/SKILL.md."
)

# ------------------------------------------------------------------------- addresses


@dataclass(frozen=True)
class Repository:
    """A place on GitHub: ``at`` is a branch, tag or commit with the path behind it."""

    owner: str
    repo: str
    at: tuple[str, ...] = ()
    skill: str | None = None


@dataclass(frozen=True)
class OneFile:
    """A text file on any other server."""

    url: httpx.URL


def parse_address(address: str) -> Repository | OneFile:
    """What a web address stands for. Nothing is sent.

    Raises:
        AddressError: it is not an address that is downloaded from.
    """
    address = address.strip()
    if not address or len(address) > _MAX_ADDRESS or not address.isprintable():
        raise AddressError("this is not a web address", hint=_WAYS)
    for hit in character_hits(address, Lines(address), script=True):
        raise AddressError(f"{hit.detail}. Nothing was downloaded")
    if "://" not in address:
        raise AddressError(f"{excerpt(address)} is not a full web address", hint=_WAYS)
    try:
        url = httpx.URL(address)
        port = url.port
    except (httpx.InvalidURL, ValueError) as exc:
        raise AddressError(f"{excerpt(address)} is not a web address") from exc
    if url.scheme != "https" or not url.host:
        raise AddressError(
            f"{excerpt(address)} does not start with https://",
            hint="Without it, anyone on the way could change what is checked.",
        )
    if url.userinfo:
        raise AddressError("the address holds a user name or password: leave it out")
    if port not in (None, 443):
        raise AddressError(f"port {port} is not used: only the usual one of https is")
    host = url.host.lower().rstrip(".").removeprefix("www.")
    parts = tuple(
        unquote(p)
        for p in url.raw_path.decode("ascii").partition("?")[0].split("/")
        if p
    )
    if any(
        part in (".", "..") or "/" in part or not part.isprintable() for part in parts
    ):
        raise AddressError(f"{excerpt(address)} has a path that is not plain")
    if host == "github.com":
        return _on_github(parts)
    if host == "raw.githubusercontent.com":
        return _repository(parts[:2], at=parts[2:])
    if host == "skills.sh":
        if len(parts) not in (2, 3):
            raise AddressError("this page of skills.sh is not a skill", hint=_WAYS)
        return _repository(parts[:2], skill=parts[2] if len(parts) == 3 else None)
    if not parts:
        raise AddressError(f"{excerpt(address)} is a site, not a file", hint=_WAYS)
    return OneFile(url.copy_with(fragment=None))


def _repository(
    name: tuple[str, ...], *, at: tuple[str, ...] = (), skill: str | None = None
) -> Repository:
    if len(name) != 2:
        raise AddressError("the address names no repository", hint=_WAYS)
    owner, repo = name[0], name[1].removesuffix(".git")
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo):
        raise AddressError(f"{excerpt('/'.join(name))} is not a repository on GitHub")
    if at[:2] in (("refs", "heads"), ("refs", "tags")):
        at = at[2:]
    return Repository(owner, repo, at, skill)


def _on_github(parts: tuple[str, ...]) -> Repository:
    name, rest = parts[:2], parts[2:]
    if not rest:
        return _repository(name)
    if rest[0] in ("tree", "blob", "raw") and len(rest) > 1:
        return _repository(name, at=rest[1:])
    raise AddressError("this page of GitHub is not a folder or a file", hint=_WAYS)


# --------------------------------------------------------------------------- download


class _Client:
    """Downloads small texts, within the limits of one audit."""

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client
        self._left = MAX_TOTAL_BYTES
        self.requests = 0

    async def get(
        self, address: str | httpx.URL, *, limit: int, accept: str = "*/*"
    ) -> bytes:
        """The body of ``address``.

        Raises:
            FetchError: it could not be downloaded, is too large or leads elsewhere.
        """
        first = url = httpx.URL(address)
        for _ in range(_MAX_REDIRECTS + 1):
            answer = await self._once(url, limit=limit, accept=accept)
            if isinstance(answer, bytes):
                return answer
            url = self._next(url, answer, first)
        raise FetchError(f"{_shown(first)} sends the browser on too many times")

    async def _once(self, url: httpx.URL, *, limit: int, accept: str) -> bytes | str:
        self.requests += 1
        headers = {"Accept": accept, "Accept-Encoding": "identity"}
        try:
            async with self._client.stream("GET", url, headers=headers) as response:
                status = response.status_code
                if status in _REDIRECTS:
                    return str(response.headers.get("location", ""))
                if status != 200:
                    raise _refused(url, response)
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise FetchError(f"{_shown(url)} answers with packed data")
                body = bytearray()
                async for chunk in response.aiter_raw():
                    body += chunk
                    self._left -= len(chunk)
                    if len(body) > limit:
                        raise FetchError(f"{_shown(url)} is {too_large(limit)}")
                    if self._left < 0:
                        raise FetchError(
                            f"the files are {too_large(MAX_TOTAL_BYTES)} together"
                        )
                return bytes(body)
        except httpx.HTTPError as exc:
            blocked = blocked_reason(exc)
            reason = blocked or f"could not reach {url.host}: {type(exc).__name__}"
            raise FetchError(reason) from exc

    @staticmethod
    def _next(url: httpx.URL, location: str, first: httpx.URL) -> httpx.URL:
        try:
            target = httpx.URL(urljoin(str(url), location))
        except (httpx.InvalidURL, ValueError) as exc:
            raise FetchError(f"{_shown(url)} leads to a broken address") from exc
        if not location or not same_origin(target, first) or target.userinfo:
            raise FetchError(
                f"{_shown(url)} leads to another address, {excerpt(_shown(target))}, "
                "and was not followed",
                hint="Look at that address, and give it yourself if you trust it.",
            )
        return target


def _shown(url: httpx.URL) -> str:
    """The address without its query, which can hold a key."""
    return str(url.copy_with(query=None, fragment=None, userinfo=b""))


def _refused(url: httpx.URL, response: httpx.Response) -> FetchError:
    status = response.status_code
    if status == 429 or (
        status == 403 and response.headers.get("x-ratelimit-remaining") == "0"
    ):
        return FetchError(
            f"{url.host} takes no more requests from this address for now",
            hint="GitHub allows 60 an hour without an account. Try again later, or clone "
            "the repository and run chaos-kitten audit on it.",
        )
    if status in (404, 422):  # GitHub answers 422 for a branch that does not exist
        return _NotFound(f"{_shown(url)} does not exist, or is private")
    return FetchError(f"{_shown(url)} answered with HTTP {status}")


class _NotFound(FetchError):
    pass


def _is_text(data: bytes) -> bool:
    return data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\0" not in data


# ----------------------------------------------------------------------- what to read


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


class _Wanted(NamedTuple):
    limit: int
    """How large the file may be."""
    kind: str
    """What it is checked as."""


def _read_by_the_audit(paths: Iterable[str]) -> dict[str, _Wanted]:
    """The files that an audit of ``paths`` reads."""
    asked = _Asked(paths)
    files, _ = find_agent_files(asked)
    for folder, skill_file in skill_folders(files):
        check_packages(asked, folder, skill_file)
    kinds = {file.path: str(file.kind) for file in files}
    return {
        path: _Wanted(limit, kinds.get(path, "package"))
        for path, limit in asked.limits.items()
    }


# ------------------------------------------------------------------------------ GitHub


@dataclass(frozen=True)
class _Entry:
    kind: str
    """``file``, ``folder``, ``link`` or ``module`` (another repository)."""
    checksum: str
    size: int


_KINDS: Final = {"10": "file", "04": "folder", "12": "link"}


def _entries(listed: list[Any], repository: str) -> dict[str, _Entry]:
    """The listing of a commit. Nothing in it is taken on trust."""
    entries: dict[str, _Entry] = {}
    for item in listed:
        path = item.get("path") if isinstance(item, dict) else None
        if not isinstance(path, str) or not _is_plain(path):
            raise FetchError(f"{repository} has a file name that is not plain")
        size, checksum = item.get("size"), item.get("sha")
        entries[path] = _Entry(
            _KINDS.get(str(item.get("mode"))[:2], "module"),
            checksum if isinstance(checksum, str) else "",
            size if isinstance(size, int) else 0,
        )
    return entries


def _is_plain(path: str) -> bool:
    try:
        path.encode()
    except UnicodeEncodeError:
        return False
    return "\0" not in path and not {"", ".", ".."}.intersection(path.split("/"))


def _matches(data: bytes, checksum: str) -> bool:
    """Whether ``data`` is what Git lists under ``checksum``."""
    algorithm = "sha256" if len(checksum) == 64 else "sha1"
    digest = hashlib.new(algorithm, usedforsecurity=False)
    digest.update(b"blob %d\0" % len(data) + data)
    return digest.hexdigest() == checksum


def _folder(path: str) -> str:
    return path.rpartition("/")[0]


def _is_skill_file(path: str) -> bool:
    return path.rsplit("/", 1)[-1].lower() == "skill.md"


def _below(path: str, folders: Iterable[str]) -> bool:
    return any(not f or path == f or path.startswith(f + "/") for f in folders)


_NAME: Final = re.compile(r"^name[ \t]*:(.*)(?:\r?\n)*(?=([ \t]?))", re.M)
_PLAIN_NAME: Final = re.compile(r"[ \t]+([\"']?)([\w][\w .-]{0,200})\1[ \t\r]*")


def _slug(name: str) -> str:
    """A name as the installer compares it: ``PDF_Tools`` is ``pdf-tools``."""
    slug = re.sub(r"[\s_]+", "-", name.strip().lower())
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9-]", "", slug)).strip("-")


def _may_be_called(text: str, skill: str) -> bool:
    """Whether a skill gives itself the name ``skill``, or writes its name in a way that
    this does not read, for example as an escape or on the next line."""
    header = FRONTMATTER.match(text)
    if header is None:
        return text.lstrip("\ufeff \t\r\n").startswith("---")
    names = _NAME.findall(header.group())
    if len(names) != 1:
        return "name" in header.group() or "\\" in header.group()
    value, indented = names[0]
    plain = _PLAIN_NAME.fullmatch(value)
    if plain is None or indented:
        return True
    name = plain.group(2)
    return name == skill or (_slug(name) == _slug(skill) != "")


class _Commit:
    """The files of one commit on GitHub."""

    def __init__(self, client: _Client, place: Repository) -> None:
        self._client = client
        self._at = place.at
        self.name = f"{place.owner}/{place.repo}"
        self.id = ""
        self.entries: dict[str, _Entry] = {}
        self.notes: list[str] = []
        self.missing: list[str] = []

    async def open(self) -> str:
        """Tie the address to a commit and list its files. Returns the path behind it."""
        at = self._at
        path = ""
        if not at:
            try:
                self.id = await self._find("HEAD")
            except _NotFound as exc:
                raise FetchError(
                    f"{self.name} does not exist on GitHub, or is private"
                ) from exc
        # A branch can be called "feature/x", which looks like a branch and a folder.
        for length in range(1, min(len(at), 4) + 1):
            try:
                self.id = await self._find("/".join(at[:length]))
            except _NotFound:
                continue
            path = "/".join(at[length:])
            break
        if not self.id:
            wanted = excerpt("/".join(at))
            raise FetchError(
                f"{self.name} has no branch, tag or commit {wanted}, or is private"
            )
        self.notes.append(
            f"checked at commit {self.id}. Install that commit: a branch can hold something "
            "else a minute later"
        )
        if at and (_LOOKS_LIKE_COMMIT.fullmatch(at[0]) or at[0] in ("refs", "pull")):
            await self._check_owner()
        answer = await self._ask(f"git/trees/{self.id}?recursive=1", _MAX_LISTING_BYTES)
        listed = answer.get("tree")
        if answer.get("truncated") or not isinstance(listed, list):
            raise FetchError(
                f"{self.name} has too many files to list",
                hint="Clone it and run chaos-kitten audit on the folder of the skill.",
            )
        self.entries = _entries(listed, self.name)
        return path

    async def _find(self, ref: str) -> str:
        data = await self._client.get(
            f"{_API}/{self.name}/commits/{quote(ref, safe='')}",
            limit=1024,
            accept="application/vnd.github.sha",
        )
        commit = data.decode("ascii", "replace").strip()
        if not _COMMIT.fullmatch(commit):
            raise FetchError("GitHub gave an answer that is no commit")
        return commit

    async def _ask(self, path: str, limit: int) -> dict[str, Any]:
        data = await self._client.get(
            f"{_API}/{self.name}/{path}",
            limit=limit,
            accept="application/vnd.github+json",
        )
        try:
            answer = json.loads(data)
        except (ValueError, RecursionError) as exc:
            raise FetchError("GitHub gave an answer that is no JSON") from exc
        if not isinstance(answer, dict):
            raise FetchError("GitHub gave an answer in an unknown form")
        return answer

    async def _check_owner(self) -> None:
        """GitHub shows the commits of every fork under the address of the original."""
        try:
            path = f"compare/HEAD...{self.id}?per_page=1"
            answer = await self._ask(path, _MAX_LISTING_BYTES)
            known = answer.get("status") in ("identical", "behind")
        except FetchError:
            known = False
        if not known:
            self.notes.append(
                f"commit {self.id[:12]} is not in the main branch of {self.name}. GitHub "
                "shows the commits of every fork under this address, so someone else may "
                "have written it"
            )

    # -------------------------------------------------------------- downloading

    async def text(self, path: str, limit: int) -> bytes | str:
        """The bytes of a file, or why it was not read."""
        entry = self.entries[path]
        if entry.size > limit:
            return too_large(limit)
        address = f"{_RAW}/{self.name}/{self.id}/{quote(path)}"
        data = await self._client.get(address, limit=limit)
        if not _matches(data, entry.checksum):
            raise FetchError(f"{excerpt(path)} arrived changed or cut off. Try again")
        if data.startswith(_LFS):
            return "it is kept in Git LFS, outside the repository"
        return data if _is_text(data) else "it is no text"

    async def texts(self, limits: dict[str, int]) -> dict[str, bytes | str]:
        """:meth:`text` of several files, a few at a time."""
        size = sum(
            min(self.entries[path].size, limit) for path, limit in limits.items()
        )
        if len(limits) > MAX_FILES or size > MAX_TOTAL_BYTES:
            raise FetchError(
                f"there are {len(limits):,} files to read ({size / 1024 / 1024:.1f} MiB), more "
                f"than the {MAX_FILES} files or {MAX_TOTAL_BYTES // 1024 // 1024} MiB that are "
                "downloaded",
                hint="Give the address of one skill, or clone the repository and run "
                "chaos-kitten audit on it.",
            )
        turn = asyncio.Semaphore(_AT_ONCE)

        async def one(path: str, limit: int) -> bytes | str:
            async with turn:
                return await self.text(path, limit)

        tasks = [asyncio.ensure_future(one(*item)) for item in limits.items()]
        try:
            return dict(zip(limits, await asyncio.gather(*tasks), strict=True))
        finally:
            for task in tasks:
                task.cancel()

    # ----------------------------------------------------------------- choosing

    def is_file(self, path: str) -> bool:
        entry = self.entries.get(path)
        return entry is not None and entry.kind == "file"

    async def folders(self, path: str, skill: str | None) -> tuple[str, ...]:
        """The folders to check for an address (``""``: all)."""
        if skill is not None:
            return await self._called(skill)
        entry = self.entries.get(path)
        if entry and entry.kind == "link":
            target = await self._follow(path)
            path = path if target is None else target
            entry = self.entries.get(path)
        if not path or (entry and entry.kind == "folder"):
            return (path,)
        if entry and entry.kind == "file":
            return (_folder(path) if _is_skill_file(path) else path,)
        what = "leads out of" if entry else "is not in"
        raise FetchError(
            f"{excerpt(path)} {what} {self.name}",
            hint="Give the address of the folder that holds SKILL.md, or of the repository.",
        )

    async def _called(self, skill: str) -> tuple[str, ...]:
        """The skills with this name: of their folder, or the one they give themselves.

        The installer can pick either, so a clean skill in a folder of that name must not
        stand in for another one. All of them are checked.
        """
        files = [
            p for p, e in self.entries.items() if e.kind == "file" and _is_skill_file(p)
        ]
        texts = await self.texts(dict.fromkeys(files, MAX_FILE_BYTES))
        # A SKILL.md that is a link is not read here, so it counts as one with the name.
        found = {
            _folder(p)
            for p, e in self.entries.items()
            if e.kind == "link" and _is_skill_file(p)
        }
        found |= {
            _folder(path)
            for path, data in texts.items()
            if _slug(_folder(path).rsplit("/", 1)[-1]) == _slug(skill) != ""
            or not isinstance(data, bytes)
            or _may_be_called(decode(data), skill)
        }
        if not found:
            raise FetchError(
                f"{self.name} has no skill called {excerpt(skill)}",
                hint="Open the repository on GitHub and give the address of the folder.",
            )
        self._leave_out_modules(("",))
        return tuple(sorted(found))

    def _leave_out(self, one: str, more: str, paths: list[str]) -> None:
        if not paths:
            return
        what = f"{one} was" if len(paths) == 1 else f"{len(paths):,} {more} were"
        shown = ", ".join(paths[:3]) + (", ..." if len(paths) > 3 else "")
        note = f"{what} not checked: {shown}"
        if note not in self.missing:
            self.missing.append(note)

    def _leave_out_modules(self, folders: tuple[str, ...]) -> None:
        """Other repositories below ``folders``: the installer looks for skills there."""
        self._leave_out(
            "another repository inside this one",
            "other repositories inside this one",
            [
                p
                for p, e in self.entries.items()
                if e.kind == "module" and _below(p, folders)
            ],
        )

    async def choose(self, folders: tuple[str, ...]) -> dict[str, str]:
        """``{path: path of its content}`` of the files below ``folders``.

        A link counts as what it leads to. One that leads out of the repository, and
        another repository inside this one, go to :attr:`missing` when an agent could load
        them.
        """
        inside = {p: e for p, e in self.entries.items() if _below(p, folders)}
        skills = frozenset(_folder(p) for p in inside if _is_skill_file(p))
        own = {path: path for path, entry in inside.items() if entry.kind == "file"}
        linked: dict[str, str] = {}
        lost: list[str] = []
        links = 0
        for path, entry in inside.items():
            if entry.kind != "link" or not _matters(path, skills):
                continue
            links += 1
            target = None
            if links <= _MAX_LINKS and len(linked) <= _MAX_LINKED:
                target = await self._follow(path)
            if target is None or not self._add_linked(linked, path, target, folders):
                lost.append(path)
        self._leave_out(
            "a link that leads elsewhere", "links that lead elsewhere", lost
        )
        self._leave_out_modules(folders)
        return _without_copies(own, linked)

    def _add_linked(
        self, linked: dict[str, str], path: str, target: str, folders: tuple[str, ...]
    ) -> bool:
        """Add what the link at ``path`` leads to. Returns whether that is all of it."""
        entry = self.entries.get(target)
        if entry and entry.kind == "file":
            linked[path] = target
            return True
        if _below(path, (target,)):
            return True  # a folder around the link: nothing new
        complete = entry is not None and entry.kind == "folder"
        for name, found in self.entries.items():
            if not name.startswith(target + "/"):
                continue
            if found.kind == "file":
                linked[path + name[len(target) :]] = name
            elif found.kind != "folder" and not _below(name, folders):
                complete = False
        return complete

    async def _follow(self, path: str) -> str | None:
        """Where a link ends inside the repository (``""``: at its top folder)."""
        for _ in range(5):
            entry = self.entries.get(path)
            if entry is None or entry.kind != "link":
                return path if entry else None
            data = await self.text(path, 4096)
            target = decode(data) if isinstance(data, bytes) else "/"
            if target.startswith("/"):
                return None
            path = posixpath.normpath(posixpath.join(_folder(path), target))
            if path == ".":
                return ""
        return None


def _without_copies(own: dict[str, str], linked: dict[str, str]) -> dict[str, str]:
    """All files, without links to files that are checked under their own name anyway."""

    def read(chosen: dict[str, str]) -> set[tuple[str, str]]:
        wanted = _read_by_the_audit(chosen)
        return {(chosen[path], what.kind) for path, what in wanted.items()}

    if not linked:
        return own
    everything = {**own, **linked}
    needed, known = read(everything), {source for source, _ in read(own)}
    fewer = own | {path: to for path, to in linked.items() if to not in known}
    return fewer if read(fewer) >= needed else everything


def _matters(path: str, skills: frozenset[str]) -> bool:
    """Whether an agent could load what a link at ``path`` leads to."""
    parts = path.split("/")
    if ".bin" in parts or (SKIPPED_DIRS - {"node_modules"}).intersection(parts):
        return False
    return (
        in_skill(path, skills)
        or classify(path, skills) is not None
        or any(part.lower() == "skills" or part.startswith(".") for part in parts)
    )


# ------------------------------------------------------------------------------- audit


@dataclass
class Fetched:
    """The files of an address, in memory."""

    files: list[AgentFile]
    warnings: list[str]
    listed: list[str]
    tree: MemoryTree | None
    target: str
    """The address that was checked, on GitHub with the commit."""
    addresses: dict[str, str]
    """Where each file is, on GitHub without the link that led to it."""
    complete: bool
    requests: int
    hits: list[tuple[str, Hit]] = field(default_factory=list)

    def address_of(self, path: str) -> str:
        return self.addresses.get(path, self.target)


async def _from_github(client: _Client, place: Repository) -> Fetched:
    commit = _Commit(client, place)
    path = await commit.open()
    folders = await commit.folders(path, place.skill)
    site = f"https://github.com/{commit.name}"
    blob = f"{site}/blob/{commit.id}/"
    if len(folders) == 1 and commit.is_file(folders[0]):
        data = await commit.text(folders[0], MAX_FILE_BYTES)
        if isinstance(data, str):
            raise FetchError(f"{excerpt(folders[0])} was not checked: {data}")
        address = blob + quote(folders[0])
        return _alone(client, folders[0], data, address, commit.notes)
    chosen = await commit.choose(folders)
    wanted = _read_by_the_audit(chosen)
    if not wanted:
        raise FetchError(
            f"there is no skill and no file for agents here: {place.owner}/{place.repo}"
        )
    sources: dict[str, int] = {}
    for name, what in wanted.items():
        sources[chosen[name]] = max(what.limit, sources.get(chosen[name], 0))
    texts = await commit.texts(sources)
    unread = "it was not downloaded"
    tree = MemoryTree({p: texts.get(source, unread) for p, source in chosen.items()})
    listed: list[str] = []
    files, warnings = find_agent_files(tree, listed)
    only = folders[0] if len(folders) == 1 else ""
    return Fetched(
        files=files,
        warnings=[*commit.notes, *commit.missing, *warnings],
        listed=listed,
        tree=tree,
        target=f"{site}/tree/{commit.id}" + (f"/{quote(only)}" if only else ""),
        addresses={path: blob + quote(source) for path, source in chosen.items()},
        complete=not commit.missing
        and all(isinstance(data, bytes) for data in texts.values()),
        requests=client.requests,
    )


async def _one_file(client: _Client, url: httpx.URL) -> Fetched:
    data = await client.get(
        url, limit=MAX_FILE_BYTES, accept="text/markdown, text/plain, */*"
    )
    shown = _shown(url)
    if not _is_text(data):
        raise FetchError(
            f"{shown} is no text",
            hint="Archives and programs are not opened. Unpack it in an empty folder "
            "yourself, and run chaos-kitten audit on that.",
        )
    if _PAGE.match(decode(data)):
        raise FetchError(f"{shown} is a web page, not a skill", hint=_WAYS)
    name = unquote(url.path.rstrip("/").rsplit("/", 1)[-1]) or "SKILL.md"
    digest = hashlib.sha256(data).hexdigest()
    note = (
        f"this is what {url.host} sent now (SHA-256 {digest}). It can send something else "
        "to the next visitor, so compare the file that you install"
    )
    return _alone(client, name, data, shown, [note])


def _alone(
    client: _Client, path: str, data: bytes, address: str, notes: list[str]
) -> Fetched:
    """One file, without what may be next to it."""
    text = decode(data)
    scripts = {order.script: None for order in script_orders(plain_text(text))}
    warnings = list(notes)
    if scripts:
        names = ", ".join(excerpt(script) for script in list(scripts)[:3])
        warnings.append(
            f"only this file was checked, and it names {len(scripts)} script(s) that were "
            f"not: {names}"
        )
    hit = address_hit(address)
    return Fetched(
        files=[AgentFile(path, kind_of_file(path), text)],
        warnings=warnings,
        listed=[],
        tree=None,
        target=address,
        addresses={path: address},
        complete=not scripts,
        requests=client.requests,
        hits=[(path, hit)] if hit else [],
    )


async def fetch(
    place: Repository | OneFile,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver | None = None,
) -> Fetched:
    """Download what an audit of ``place`` reads.

    Tests give a ``transport``; otherwise connections are made only to public addresses
    (``resolver`` is the name resolution).

    Raises:
        FetchError: it could not be downloaded, is too large, or there is nothing to check.
    """
    try:
        with anyio.fail_after(MAX_SECONDS):
            async with httpx.AsyncClient(
                timeout=_REQUEST_SECONDS,
                follow_redirects=False,
                trust_env=False,
                headers={"User-Agent": f"chaos-kitten/{__version__}"},
                transport=transport
                or PinnedTransport(resolver=resolver, public_only=True),
            ) as session:
                client = _Client(session)
                if isinstance(place, Repository):
                    return await _from_github(client, place)
                return await _one_file(client, place.url)
    except TimeoutError as exc:
        raise FetchError(f"it took longer than {MAX_SECONDS:.0f} seconds") from exc


def audit_address(
    address: str,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver | None = None,
) -> ScanResult:
    """Check the skill at a web address without installing it.

    The status is ``incomplete`` when a file that the audit should read was not read.

    Raises:
        AddressError: the address is not one that is downloaded from. Nothing was sent.
        FetchError: it could not be downloaded, or there is nothing to check.
    """
    place = parse_address(address)
    started = datetime.now(timezone.utc)
    fetched = asyncio.run(fetch(place, transport=transport, resolver=resolver))
    result = audit_files(
        fetched.files,
        fetched.warnings,
        listed=fetched.listed,
        tree=fetched.tree,
        shown=fetched.address_of,
        started=started,
        extra=fetched.hits,
    )
    result.target = fetched.target
    result.stats.requests_sent = fetched.requests
    if not fetched.complete:
        result.status = ScanStatus.INCOMPLETE
    return result


__all__ = [
    "MAX_FILES",
    "MAX_SECONDS",
    "MAX_TOTAL_BYTES",
    "Fetched",
    "OneFile",
    "Repository",
    "audit_address",
    "fetch",
    "parse_address",
]
