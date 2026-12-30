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
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Final
from urllib.parse import quote, unquote, urljoin

import anyio
import httpx

from chaos_kitten._version import __version__
from chaos_kitten.audit.characters import character_hits, plain_text
from chaos_kitten.audit.files import AgentFile, find_agent_files, kind_of_file
from chaos_kitten.audit.orders import script_orders
from chaos_kitten.audit.repository import (
    Chosen,
    Entry,
    Repository,
    entries_of,
    folder_of,
    is_skill_file,
    named,
    too_many,
)
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.runner import audit_files
from chaos_kitten.audit.sources import address_hit
from chaos_kitten.audit.text import Lines, excerpt
from chaos_kitten.audit.tree import MAX_FILE_BYTES, MemoryTree, decode, too_large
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
#: Seconds before asking a busy server again.
_WAITS: Final = (3.0, 10.0)
_MAX_ATTRIBUTES: Final = 30
_MAX_ADDRESS: Final = 2_000

_API: Final = "https://api.github.com/repos"
_RAW: Final = "https://raw.githubusercontent.com"
_REDIRECTS: Final = frozenset({301, 302, 303, 307, 308})
_OWNER: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_REPO: Final = re.compile(r"(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")
_COMMIT: Final = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_PAGE: Final = re.compile(
    r"\s{0,200}(?:<!--.{0,2000}?-->\s{0,200})?<(?:!doctype|html)\b", re.I | re.S
)
_LFS: Final = b"version https://git-lfs.github.com/spec/"
_UTF16: Final = (b"\xff\xfe", b"\xfe\xff")
#: Files that a lone file names: links, commands and the usual folders of a skill.
_BESIDE: Final = re.compile(
    r"\]\([ \t]{0,9}<?(?![a-z][a-z0-9+.-]{0,20}:|[#/])([^)\s>#?]{1,200})"
    r"|(?<![\w./:@-])((?:\./)?(?:scripts?|references?|assets|resources|templates?|tools|lib|bin"
    r"|examples?|docs|rules)/[\w./-]{0,200}\w)"
    r"|(?<![\w./-])(?:bash|sh|zsh|source|node|python3?|ruby|perl|pwsh)[ \t]{1,9}"
    r"(\.[\w./-]{0,200}|[\w-]{1,99}\.(?:sh|py|js|mjs|cjs|ts|rb|pl|ps1))(?![\w/])",
    re.I,
)
#: Pages of skills.sh that are not an owner on GitHub.
_PAGES: Final = frozenset({"agents", "audits", "docs", "p", "topics"})
_WAYS: Final = (
    "Give the https:// address of a GitHub repository or a folder in it, of a skill on "
    "skills.sh, or of one text file such as https://example.com/SKILL.md."
)

# ------------------------------------------------------------------------- addresses


@dataclass(frozen=True)
class Place:
    """A place on GitHub: ``at`` is a branch, tag or commit with the path behind it."""

    owner: str
    repo: str
    at: tuple[str, ...] = ()
    skill: str | None = None


@dataclass(frozen=True)
class OneFile:
    """A text file on any other server."""

    url: httpx.URL


def parse_address(address: str) -> Place | OneFile:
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
        port, name = url.port, url.host  # each can find the address broken
    except (httpx.InvalidURL, ValueError) as exc:
        raise AddressError(f"{excerpt(address)} is not a web address") from exc
    if url.scheme != "https" or not name:
        raise AddressError(
            f"{excerpt(address)} does not start with https://",
            hint="Without it, anyone on the way could change what is checked.",
        )
    if url.userinfo:
        raise AddressError("the address holds a user name or password: leave it out")
    if port not in (None, 443):
        raise AddressError(f"port {port} is not used: only the usual one of https is")
    host = name.lower().rstrip(".").removeprefix("www.")
    parts = tuple(
        unquote(p)
        for p in url.raw_path.decode("ascii").partition("?")[0].split("/")
        if p
    )
    if any(
        part in (".", "..") or "/" in part or not part.isprintable() for part in parts
    ):
        raise AddressError(f"{excerpt(address)} has a path that is not plain")
    if url.fragment and host in ("github.com", "skills.sh"):
        raise AddressError(
            f"the address goes on after #: {excerpt(url.fragment)}",
            hint="An installer can take that for another branch or skill. Leave it out, or "
            "give the address of the branch: https://github.com/OWNER/REPO/tree/BRANCH.",
        )
    if host == "github.com":
        return _on_github(parts)
    if host == "raw.githubusercontent.com":
        return _repository(parts[:2], at=parts[2:])
    if host == "skills.sh":
        if len(parts) not in (2, 3) or parts[0] in _PAGES:
            raise AddressError("this page of skills.sh is not a skill", hint=_WAYS)
        return _repository(parts[:2], skill=parts[2] if len(parts) == 3 else None)
    if not parts or "." not in parts[-1]:
        # An installer looks for a list of skills there, which is something else.
        raise AddressError(f"{excerpt(address)} is a site, not a file", hint=_WAYS)
    return OneFile(url.copy_with(fragment=None))


def _repository(
    name: tuple[str, ...], *, at: tuple[str, ...] = (), skill: str | None = None
) -> Place:
    if len(name) != 2:
        raise AddressError("the address names no repository", hint=_WAYS)
    owner, repo = name[0], name[1].removesuffix(".git")
    if not _OWNER.fullmatch(owner) or not _REPO.fullmatch(repo):
        raise AddressError(f"{excerpt('/'.join(name))} is not a repository on GitHub")
    if at[:2] in (("refs", "heads"), ("refs", "tags")):
        at = at[1:]  # "heads/v1" and "tags/v1" can be two commits
    return Place(owner, repo, at, skill)


def _on_github(parts: tuple[str, ...]) -> Place:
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
        try:
            first = url = httpx.URL(address)
        except httpx.InvalidURL as exc:  # a file name that is too long for an address
            raise FetchError(f"{excerpt(str(address))} is not an address") from exc
        redirects = 0
        waits = [*_WAITS]
        while redirects <= _MAX_REDIRECTS:
            try:
                answer = await self._once(url, limit=limit, accept=accept)
            except _Busy as exc:
                if not waits:
                    raise
                await asyncio.sleep(min(waits.pop(0), exc.seconds))
                continue
            if isinstance(answer, bytes):
                return answer
            url = self._next(url, answer, first)
            redirects += 1
        raise FetchError(f"{_shown(first)} sends the browser on too many times")

    async def _once(self, url: httpx.URL, *, limit: int, accept: str) -> bytes | str:
        self.requests += 1
        headers = {"Accept": accept, "Accept-Encoding": "identity"}
        try:
            async with self._client.stream("GET", url, headers=headers) as response:
                self._client.cookies.clear()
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


class _NotFound(FetchError):
    pass


class _Busy(FetchError):
    """The server asks to come back in some ``seconds``."""

    seconds: float


def _refused(url: httpx.URL, response: httpx.Response) -> FetchError:
    status = response.status_code
    used_up = response.headers.get("x-ratelimit-remaining") == "0"
    if status == 429 or (status == 403 and used_up):
        kind = _Busy if status == 429 and not used_up else FetchError
        error = kind(
            f"{url.host} takes no more requests from here for now",
            hint="GitHub answers 60 questions an hour without an account, and slows down many "
            "downloads. Try again later, or clone the repository and run chaos-kitten "
            "audit on it.",
        )
        if isinstance(error, _Busy):
            wait = response.headers.get("retry-after", "")
            error.seconds = float(wait) if re.fullmatch(r"\d{1,6}", wait) else 60.0
        return error
    if status in (404, 422):  # GitHub answers 422 for a branch that does not exist
        return _NotFound(f"{_shown(url)} does not exist, or is private")
    return FetchError(f"{_shown(url)} answered with HTTP {status}")


def _is_text(data: bytes) -> bool:
    """Whether ``data`` is text that everybody reads in the same way.

    UTF-16 is not: a shell skips its mark and runs what is behind it.
    """
    return b"\0" not in data and not data.startswith(_UTF16)


# ------------------------------------------------------------------------------ GitHub


def _matches(data: bytes, checksum: str) -> bool:
    """Whether ``data`` is what Git lists under ``checksum``."""
    algorithm = "sha256" if len(checksum) == 64 else "sha1"
    digest = hashlib.new(algorithm, usedforsecurity=False)
    digest.update(b"blob %d\0" % len(data) + data)
    return digest.hexdigest() == checksum


class _Commit:
    """The files of one commit on GitHub."""

    def __init__(self, client: _Client, place: Place) -> None:
        self._client = client
        self._place = place
        self.name = f"{place.owner}/{place.repo}"
        self.id = ""
        self.notes: list[str] = []
        self.missing: list[str] = []
        self.listing = Repository({}, self._link)

    async def open(self) -> str:
        """Tie the address to a commit and list its files. Returns the path behind it."""
        at = self._place.at
        path = ""
        if not at:
            try:
                self.id = await self._find("HEAD")
            except _NotFound as exc:
                raise FetchError(
                    f"{self.name} does not exist on GitHub, or is private"
                ) from exc
        # A branch can be called "feature/x", which looks like a branch and a folder.
        first = 2 if at[:1] in (("heads",), ("tags",)) else 1
        for length in range(first, min(len(at), 5) + 1):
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
        if at and (self.id.startswith(at[0].lower()) or at[0] in ("refs", "pull")):
            await self._check_owner()
        answer = await self._ask(f"git/trees/{self.id}?recursive=1")
        listed = answer.get("tree")
        if answer.get("truncated") or not isinstance(listed, list):
            raise too_many(self.name)
        self.listing = Repository(entries_of(listed, self.name), self._link)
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

    async def _ask(self, path: str) -> dict[str, Any]:
        data = await self._client.get(
            f"{_API}/{self.name}/{path}",
            limit=_MAX_LISTING_BYTES,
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
            answer = await self._ask(f"compare/HEAD...{self.id}?per_page=1")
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

    async def text(self, path: str, limit: int = MAX_FILE_BYTES) -> bytes | str:
        """The bytes of a file, or why it was not read."""
        entry: Entry = self.listing.entries[path]
        if entry.size > limit:
            return too_large(limit)
        address = f"{_RAW}/{self.name}/{self.id}/{quote(path)}"
        data = await self._client.get(address, limit=limit)
        if not _matches(data, entry.checksum):
            raise FetchError(f"{excerpt(path)} arrived changed or cut off. Try again")
        if data.startswith(_LFS):
            return "it is kept in Git LFS, outside the repository"
        return data if _is_text(data) else "it is not plain text"

    async def _link(self, path: str) -> str | None:
        data = await self.text(path, 4096)
        return decode(data) if isinstance(data, bytes) else None

    async def texts(self, limits: dict[str, int]) -> dict[str, bytes | str]:
        """:meth:`text` of several files, a few at a time."""
        sizes = [
            min(self.listing.entries[path].size, limit)
            for path, limit in limits.items()
        ]
        if len(limits) > MAX_FILES or sum(sizes) > MAX_TOTAL_BYTES:
            raise FetchError(
                f"there are {len(limits):,} files to read ({sum(sizes) / 1024**2:.1f} MiB), "
                f"more than the {MAX_FILES:,} files or {MAX_TOTAL_BYTES // 1024**2} MiB that "
                "are downloaded",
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

    async def folders(self, path: str) -> tuple[str, ...]:
        """What the address asks to check: folders (``""``: all), or one file."""
        if self._place.skill is not None:
            return await self._called(self._place.skill)
        real = await self.listing.real(path)
        kind = self.listing.kind(real)
        if real is not None and kind == "folder":
            return (real,)
        if real is not None and kind == "file":
            return (folder_of(real) if is_skill_file(real) else real,)
        what = "leads out of" if self.listing.kind(path) else "is not in"
        raise FetchError(
            f"{excerpt(path)} {what} {self.name}",
            hint="Give the address of the folder that holds SKILL.md, or of the repository.",
        )

    async def _called(self, skill: str) -> tuple[str, ...]:
        files = self.listing.skill_files("file")
        texts = await self.texts(dict.fromkeys(files, MAX_FILE_BYTES))
        found = self.listing.called(
            skill,
            {p: decode(d) if isinstance(d, bytes) else None for p, d in texts.items()},
        )
        if not found:
            raise FetchError(
                f"{self.name} has no skill called {excerpt(skill)}",
                hint="Open the repository on GitHub and give the address of the folder.",
            )
        modules = self.listing.modules()
        if modules:
            self.missing.append(
                named(
                    "another repository in this one, where the name can stand again,",
                    "other repositories in this one, where the name can stand again,",
                    modules,
                )
            )
        return found

    async def check_attributes(self) -> None:
        """Git can store a file in another encoding than it has after a checkout."""
        files = [
            path
            for path in self.listing.entries
            if path.rpartition("/")[2] == ".gitattributes"
        ]
        few = dict.fromkeys(files[:_MAX_ATTRIBUTES], 100_000)
        texts = await self.texts(few)
        if len(few) < len(files) or any(
            isinstance(data, str) or b"working-tree-encoding" in data
            for data in texts.values()
        ):
            self.missing.append(
                "what is installed can differ from what was read: .gitattributes changes "
                "files at the checkout, or was not read"
            )


# ------------------------------------------------------------------------------- audit


@dataclass
class Fetched:
    """The files of an address, in memory."""

    files: list[AgentFile]
    notes: list[str]
    """What the reader should know."""
    missing: list[str]
    """What was not read. The result is complete only when this is empty."""
    listed: list[str]
    tree: MemoryTree | None
    target: str
    """The address that was checked, on GitHub with the commit."""
    addresses: dict[str, str]
    """Where each file is, on GitHub without the link that led to it."""
    requests: int
    hits: list[tuple[str, Hit]] = field(default_factory=list)

    def address_of(self, path: str) -> str:
        return self.addresses.get(path, self.target)


async def _from_github(client: _Client, place: Place) -> Fetched:
    commit = _Commit(client, place)
    folders = await commit.folders(await commit.open())
    await commit.check_attributes()
    site = f"https://github.com/{commit.name}"
    blob = f"{site}/blob/{commit.id}/"
    if len(folders) == 1 and commit.listing.kind(folders[0]) == "file":
        data = await commit.text(folders[0])
        if isinstance(data, str):
            raise FetchError(f"{excerpt(folders[0])} was not checked: {data}")
        address = blob + quote(folders[0])
        return _alone(client, folders[0], data, address, commit.notes, commit.missing)
    chosen = await commit.listing.choose(folders)
    if not chosen.wanted:
        raise FetchError(
            f"there is no skill and no file for agents here: {commit.name}"
        )
    texts = await commit.texts(_downloads(chosen))
    unread = "it was not downloaded"
    tree = MemoryTree(
        {p: texts.get(source, unread) for p, source in chosen.files.items()}
    )
    listed: list[str] = []
    files, problems = find_agent_files(tree, listed)
    if chosen.data:
        commit.notes.append(
            named("a data file", "data files and pictures", chosen.data)
        )
    only = folders[0] if len(folders) == 1 else ""
    return Fetched(
        files=files,
        notes=commit.notes,
        missing=[*commit.missing, *chosen.missing, *problems],
        listed=listed,
        tree=tree,
        target=f"{site}/tree/{commit.id}" + (f"/{quote(only)}" if only else ""),
        addresses={path: blob + quote(source) for path, source in chosen.files.items()},
        requests=client.requests,
    )


def _downloads(chosen: Chosen) -> dict[str, int]:
    """``{path in the repository: how large it may be}``."""
    limits: dict[str, int] = {}
    for path, wanted in chosen.wanted.items():
        source = chosen.files[path]
        limits[source] = max(wanted.limit, limits.get(source, 0))
    return limits


async def _one_file(client: _Client, url: httpx.URL) -> Fetched:
    data = await client.get(
        url, limit=MAX_FILE_BYTES, accept="text/markdown, text/plain, */*"
    )
    shown = _shown(url)
    if not _is_text(data):
        raise FetchError(
            f"{shown} is not plain text",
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
    return _alone(client, name, data, shown, [note], [])


def _alone(
    client: _Client,
    path: str,
    data: bytes,
    address: str,
    notes: list[str],
    missing: list[str],
) -> Fetched:
    """One file, without what may be next to it."""
    text = decode(data)
    if not text.strip():
        raise FetchError(f"{excerpt(address)} is empty")
    plain = plain_text(text)
    beside = [order.script for order in script_orders(plain)]
    beside += ["".join(found) for found in _BESIDE.findall(plain)]
    if beside:
        names = list(dict.fromkeys(excerpt(name.removeprefix("./")) for name in beside))
        shown = ", ".join(names[:3]) + (", ..." if names[3:] else "")
        missing = [
            *missing,
            f"only this file was checked, and it names others: {shown}",
        ]
    hit = address_hit(address)
    return Fetched(
        files=[AgentFile(path, kind_of_file(path), text)],
        notes=notes,
        missing=missing,
        listed=[],
        tree=None,
        target=address,
        addresses={path: address},
        requests=client.requests,
        hits=[(path, hit)] if hit else [],
    )


async def fetch(
    place: Place | OneFile,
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
                if isinstance(place, Place):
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
    until = time.monotonic() + MAX_SECONDS
    fetched = asyncio.run(fetch(place, transport=transport, resolver=resolver))
    warnings = [*fetched.notes, *fetched.missing]
    result = audit_files(
        fetched.files,
        warnings,
        listed=fetched.listed,
        tree=fetched.tree,
        shown=fetched.address_of,
        started=started,
        extra=fetched.hits,
        until=until,
    )
    result.target = fetched.target
    result.stats.requests_sent = fetched.requests
    # What the checks add is about something that they did not look at, too.
    if fetched.missing or len(result.warnings) > len(warnings):
        result.status = ScanStatus.INCOMPLETE
    return result


__all__ = [
    "MAX_FILES",
    "MAX_SECONDS",
    "MAX_TOTAL_BYTES",
    "Fetched",
    "OneFile",
    "Place",
    "audit_address",
    "fetch",
    "parse_address",
]
