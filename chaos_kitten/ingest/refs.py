"""In-house ``$ref`` resolver for OpenAPI / JSON Schema documents.

Why not a library: off-the-shelf resolvers fetch remote URLs and read local
files by default (SSRF and local-file disclosure from an untrusted spec),
eagerly inline the whole document (40x memory blow-ups) and crash on
recursive schemas. This resolver is lazy, bounded and refuses by default:

* ``#/...`` references inside the document always work (JSON Pointer with
  ``~0``/``~1`` and percent-decoding).
* Relative / ``file:`` references are only followed when a ``source_dir`` is
  known, and only to ``.json``/``.yaml``/``.yml`` files whose *real* path
  (symlinks resolved) stays inside that directory. Neither the named path nor
  the real path may pass through a hidden file or directory (a component
  starting with ``.``, such as ``.secrets/`` or ``.github/``). Each file goes
  through the hardened loader (byte cap, alias-bomb protection).
* ``http(s)`` references are never fetched here. :func:`fetch_remote_documents`
  pre-fetches them through an injected (scope-checked) ``fetch`` callable when
  the caller explicitly allows remote refs; documents fetched that way may only
  reference other remote documents, never local files.
* Cycles become ``{"x-circular-ref": "<ref>"}``; structures deeper than
  ``max_depth``, more than ``max_ref_nesting`` nested ``$ref`` expansions or
  larger than the node budget become ``{"x-truncated": true}``; refused or
  broken references become ``{"x-unresolved-ref": "<ref>"}``. Each problem is
  reported once through :attr:`RefResolver.warnings`.
* Expansions of acyclic references are memoized and *shared* between callers
  (the inlined output of big specs is a DAG, not 1,000 copies of the same
  tree), so treat :meth:`RefResolver.deref` results as read-only. The
  per-call budget still counts the expanded size, so no single schema can
  explode, while the lifetime budget counts only freshly built nodes.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Awaitable, Callable, Iterator, Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urldefrag, urljoin, urlsplit
from urllib.request import url2pathname

from chaos_kitten.ingest.errors import SpecError
from chaos_kitten.ingest.jsonpointer import escape_token, resolve_pointer, split_pointer
from chaos_kitten.ingest.loader import (
    DEFAULT_MAX_BYTES,
    load_document_any,
    read_file_bytes,
)

log = logging.getLogger(__name__)

CIRCULAR_KEY: Final = "x-circular-ref"
TRUNCATED_KEY: Final = "x-truncated"
UNRESOLVED_KEY: Final = "x-unresolved-ref"
DISCRIMINATOR_VALUE_KEY: Final = "x-discriminator-value"
"""Annotation put on polymorphic variants: the value their discriminator
property must carry (the ``mapping`` key, else the schema name)."""

DEFAULT_MAX_DEPTH: Final = 100
DEFAULT_MAX_SCHEMA_NODES: Final = 10_000
DEFAULT_MAX_TOTAL_NODES: Final = 2_000_000
DEFAULT_MAX_REF_NESTING: Final = 12
DEFAULT_MAX_DOCUMENTS: Final = 64
_MAX_CHAIN: Final = 64
_MAX_WARNINGS: Final = 200
_FILE_SUFFIXES: Final = frozenset({".json", ".yaml", ".yml"})
_REMOTE_SCHEMES: Final = frozenset({"http", "https"})
_REFUSED_PREFIX: Final = "urn:chaos-kitten:refused:"

# Keys whose values are literal data, never schemas: ``$ref`` inside them is data.
_DATA_KEYS: Final = frozenset({"example", "examples", "default", "enum", "const"})
# Keys whose values map arbitrary names to schemas.
_SCHEMA_MAP_KEYS: Final = frozenset(
    {"properties", "patternProperties", "definitions", "$defs", "dependentSchemas"}
)

Fetch = Callable[[str], Awaitable[str]]


class _RefFailure(Exception):
    """Internal: a reference could not (or may not) be followed."""


_MISSING: Final = object()


def is_marker(node: Any) -> bool:
    """True for resolver placeholders (circular / truncated / unresolved)."""
    return isinstance(node, dict) and (
        CIRCULAR_KEY in node or TRUNCATED_KEY in node or UNRESOLVED_KEY in node
    )


def _scheme(uri: str) -> str:
    return urlsplit(uri).scheme.lower()


def _inside(root: str, path: str) -> bool:
    """Whether ``path`` is ``root`` or below it (both absolute)."""
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:  # Windows: another drive, or mixed absolute/relative
        return False


def _iter_dicts(document: Any) -> Iterator[dict[str, Any]]:
    """Iterate over every mapping in ``document`` (iteratively), skipping literal data."""
    stack: list[Any] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            yield node
            for key, value in node.items():
                if key in _DATA_KEYS and key != "examples":
                    continue
                if isinstance(value, (dict, list)):
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(v for v in node if isinstance(v, (dict, list)))


def _absolutize(document: Any, base_uri: str, *, remote: bool) -> Any:
    """Rewrite every ``$ref`` in an external document to an absolute URI (in place).

    Documents fetched from the network may only point at other remote
    documents: any other scheme is rewritten to a refusal marker.
    """
    for node in _iter_dicts(document):
        ref = node.get("$ref")
        if not isinstance(ref, str):
            continue
        absolute = (
            urljoin(base_uri, ref) if not ref.startswith(_REFUSED_PREFIX) else ref
        )
        if (
            remote
            and _scheme(absolute) not in _REMOTE_SCHEMES
            and not absolute.startswith(_REFUSED_PREFIX)
        ):
            absolute = _REFUSED_PREFIX + ref
        node["$ref"] = absolute
    return document


class _DocumentStore:
    """Locates and loads the documents references point into."""

    def __init__(
        self,
        root: Any,
        *,
        source_dir: Path | None,
        source_url: str | None,
        remote_documents: Mapping[str, Any] | None,
        max_bytes: int,
        max_documents: int,
    ) -> None:
        self.root = root
        self.root_dir = (
            Path(os.path.realpath(source_dir)) if source_dir is not None else None
        )
        if source_url:
            self.root_base: str | None = source_url
        elif self.root_dir is not None:
            self.root_base = self.root_dir.as_uri().rstrip("/") + "/"
        else:
            self.root_base = None
        self.root_uri = urldefrag(source_url)[0] if source_url else None
        self.max_bytes = max_bytes
        self.max_documents = max_documents
        self.docs: dict[str, Any] = {}
        self.failed: dict[str, str] = {}
        for url, doc in (remote_documents or {}).items():
            self.add_remote(url, doc)

    # -- addressing -------------------------------------------------------------

    def split(self, ref: str) -> tuple[str | None, str]:
        """Return ``(document uri or None for the root, fragment)``."""
        if ref.startswith(_REFUSED_PREFIX):
            raise _RefFailure(
                "documents fetched from the network may not reference local files"
            )
        uri, _, fragment = ref.partition("#")
        if uri == "":
            return None, fragment
        if not _scheme(uri) and self.root_base is None:
            raise _RefFailure(
                "relative reference cannot be followed because the spec location is unknown"
            )
        absolute = urldefrag(urljoin(self.root_base or "", uri))[0]
        if self.root_uri is not None and absolute == self.root_uri:
            return None, fragment
        return absolute, fragment

    def canonical(self, ref: str) -> str:
        try:
            uri, fragment = self.split(ref)
        except _RefFailure:
            return ref
        return f"{uri or ''}#{fragment}"

    # -- loading ----------------------------------------------------------------

    def add_remote(self, url: str, document: Any) -> Any:
        key = urldefrag(url)[0]
        doc = _absolutize(document, key, remote=True)
        self.docs[key] = doc
        return doc

    def get(self, uri: str | None) -> Any:
        if uri is None:
            return self.root
        if uri in self.docs:
            return self.docs[uri]
        scheme = _scheme(uri)
        if scheme in _REMOTE_SCHEMES:
            raise _RefFailure(
                "remote reference refused (remote $refs are disabled; enable "
                "allow_remote_refs to resolve them through the scoped fetcher)"
            )
        if scheme != "file":
            raise _RefFailure(f"unsupported reference scheme {scheme!r}")
        if uri in self.failed:
            raise _RefFailure(self.failed[uri])
        try:
            return self._load_file(uri)
        except _RefFailure as exc:
            self.failed[uri] = str(exc)
            raise

    def _load_file(self, uri: str) -> Any:
        if self.root_dir is None:
            raise _RefFailure(
                "file references are only followed for specs loaded from disk"
            )
        parts = urlsplit(uri)
        if parts.netloc not in ("", "localhost"):
            raise _RefFailure("file references to other hosts are refused")
        named = url2pathname(parts.path)
        real = os.path.realpath(named)
        requested = os.path.normpath(named)
        root = str(self.root_dir)
        if not _inside(root, real):
            raise _RefFailure(
                "file reference points outside the spec directory; refused"
            )
        # Hidden files and directories (.env, .git, .secrets, ...) are never
        # read: neither the path the spec names nor where a symlink leads.
        for candidate in (requested, real):
            if _inside(root, candidate) and any(
                part.startswith(".")
                for part in Path(os.path.relpath(candidate, root)).parts
            ):
                raise _RefFailure(
                    "file reference points into a hidden file or directory; refused"
                )
        path = Path(real)
        if path.suffix.lower() not in _FILE_SUFFIXES:
            raise _RefFailure("only .json, .yaml and .yml files may be referenced")
        if len(self.docs) >= self.max_documents:
            raise _RefFailure(f"more than {self.max_documents} referenced documents")
        try:
            data = read_file_bytes(path, max_bytes=self.max_bytes)
            document = load_document_any(
                data, max_bytes=self.max_bytes, source=path.name
            )
        except SpecError as exc:
            raise _RefFailure(str(exc)) from exc
        key = path.as_uri()
        doc = _absolutize(document, key, remote=False)
        self.docs[uri] = doc
        self.docs[key] = doc
        return doc


class _DerefState:
    """Mutable bookkeeping of one :meth:`RefResolver.deref` call."""

    __slots__ = ("budget", "fresh", "taint")

    def __init__(self, budget: int, fresh: int) -> None:
        self.budget = budget  # expanded nodes this call may still emit
        self.fresh = fresh  # nodes this call may still build (lifetime budget)
        self.taint = 0  # markers whose presence depends on the call's context

    def take(self) -> bool:
        """Charge one freshly built node; ``False`` when a budget is exhausted."""
        if self.budget <= 0 or self.fresh <= 0:
            return False
        self.budget -= 1
        self.fresh -= 1
        return True


class RefResolver:
    """Lazy, bounded ``$ref`` resolution over one root document.

    Args:
        document: The root document (never mutated).
        source_dir: Directory relative/file references are confined to.
            ``None`` refuses every file reference.
        source_url: Location of the root document (``https://…`` or ``file://…``),
            used to resolve relative references.
        remote_documents: Pre-fetched remote documents keyed by URL (see
            :func:`fetch_remote_documents`). Anything else remote is refused.
        max_depth: Structural depth limit for :meth:`deref`.
        max_nodes: Expanded-size budget (containers) of a single :meth:`deref`.
        max_total_nodes: Budget of freshly built containers for the lifetime
            of the resolver (memoized expansions are shared, not rebuilt).
        max_ref_nesting: Maximum number of nested ``$ref`` expansions in one
            :meth:`deref` (bounds exponential fan-out of shared schemas).
        max_bytes: Byte cap for each referenced local file.
        max_documents: Cap on the number of referenced documents.
    """

    def __init__(
        self,
        document: Any,
        *,
        source_dir: Path | None = None,
        source_url: str | None = None,
        remote_documents: Mapping[str, Any] | None = None,
        max_depth: int = DEFAULT_MAX_DEPTH,
        max_nodes: int = DEFAULT_MAX_SCHEMA_NODES,
        max_total_nodes: int = DEFAULT_MAX_TOTAL_NODES,
        max_ref_nesting: int = DEFAULT_MAX_REF_NESTING,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_documents: int = DEFAULT_MAX_DOCUMENTS,
    ) -> None:
        self._store = _DocumentStore(
            document,
            source_dir=source_dir,
            source_url=source_url,
            remote_documents=remote_documents,
            max_bytes=max_bytes,
            max_documents=max_documents,
        )
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.max_ref_nesting = max_ref_nesting
        self._total_budget = max_total_nodes
        # (canonical ref, nesting level, depth) -> (expansion, expanded size)
        self._memo: dict[tuple[str, int, int], tuple[Any, int]] = {}
        self._annotations: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
        self.warnings: list[str] = []
        self._warned: set[str] = set()

    # -- warnings ---------------------------------------------------------------

    def _warn(self, key: str, message: str) -> None:
        if key in self._warned or len(self.warnings) >= _MAX_WARNINGS:
            return
        self._warned.add(key)
        self.warnings.append(message)
        log.debug("ref resolver: %s", message)

    # -- annotations ------------------------------------------------------------

    def _annotation_key(self, ref: str) -> tuple[str, tuple[str, ...]] | None:
        try:
            uri, fragment = self._store.split(ref)
            return uri or "", tuple(split_pointer(fragment, url_fragment=True))
        except (_RefFailure, ValueError):
            return None

    def annotate(self, ref: str, values: Mapping[str, Any]) -> None:
        """Lay ``values`` (``x-`` keys) over every expansion of ``ref``.

        Used by the parsers to keep facts that inlining would lose, such as
        the discriminator value of a named subtype schema.
        """
        key = self._annotation_key(ref)
        if key is not None:
            self._annotations.setdefault(key, {}).update(
                {k: v for k, v in values.items() if k.startswith("x-")}
            )

    def _annotated(self, ref: str, resolved: Any) -> Any:
        if (
            not self._annotations
            or not isinstance(resolved, dict)
            or is_marker(resolved)
        ):
            return resolved
        key = self._annotation_key(ref)
        extra = self._annotations.get(key) if key is not None else None
        return {**resolved, **extra} if extra else resolved

    def _annotate_branches(self, node: dict[str, Any], out: dict[str, Any]) -> None:
        """Record the discriminator value of each ``oneOf``/``anyOf`` ``$ref`` branch.

        Inlining loses the branch names the discriminator relies on: the
        value of a branch is its ``mapping`` key, else its schema name.
        """
        discriminator = node.get("discriminator")
        if not isinstance(discriminator, dict):
            return
        mapping = discriminator.get("mapping")
        by_target: dict[tuple[str, tuple[str, ...]], str] = {}
        if isinstance(mapping, dict):
            for value, target in mapping.items():
                if not isinstance(target, str) or not target:
                    continue
                if "/" not in target and "#" not in target:  # bare schema name
                    target = "#/components/schemas/" + escape_token(target)
                key = self._annotation_key(target)
                if key is not None:
                    by_target.setdefault(key, str(value))
        for keyword in ("oneOf", "anyOf"):
            raw_branches, branches = node.get(keyword), out.get(keyword)
            if not (isinstance(raw_branches, list) and isinstance(branches, list)):
                continue
            for index, (raw, branch) in enumerate(
                zip(raw_branches, branches, strict=False)
            ):
                if not (isinstance(raw, dict) and isinstance(raw.get("$ref"), str)):
                    continue
                if not isinstance(branch, dict) or is_marker(branch):
                    continue
                ref: str = raw["$ref"]
                key = self._annotation_key(ref)
                value = by_target.get(key) if key is not None else None
                if value is None and key is not None and key[1]:
                    value = key[1][-1]  # implicit mapping: the schema name
                if value:
                    branches[index] = {**branch, DISCRIMINATOR_VALUE_KEY: value}

    # -- lookup -----------------------------------------------------------------

    def _lookup(self, ref: str) -> Any:
        """Return the node ``ref`` points at (one hop), or ``_MISSING``."""
        try:
            uri, fragment = self._store.split(ref)
            document = self._store.get(uri)
            tokens = split_pointer(fragment, url_fragment=True)
            return resolve_pointer(document, tokens)
        except _RefFailure as exc:
            self._warn(f"ref:{ref}", f"$ref {ref!r} not resolved: {exc}")
        except ValueError:
            self._warn(
                f"ref:{ref}",
                f"$ref {ref!r} not resolved: only JSON-pointer fragments are supported",
            )
        except (KeyError, IndexError, TypeError):
            self._warn(
                f"ref:{ref}", f"$ref {ref!r} not resolved: target does not exist"
            )
        return _MISSING

    def lookup(self, ref: str) -> Any:
        """Return the raw node at ``ref`` (one hop) or ``None`` if unavailable."""
        node = self._lookup(ref)
        return None if node is _MISSING else node

    # -- shallow resolution -----------------------------------------------------

    def resolve(self, node: Any) -> Any:
        """Follow the ``$ref`` chain of ``node`` (shallow; nested refs untouched).

        Sibling keys next to ``$ref`` (``description``, ``summary``…) are laid
        over the target, as OpenAPI 3.1 specifies. The returned object may be
        shared with the document: treat it as read-only.
        """
        seen: list[str] = []
        siblings: dict[str, Any] = {}
        current = node
        for _ in range(_MAX_CHAIN):
            if not (isinstance(current, dict) and isinstance(current.get("$ref"), str)):
                break
            ref = current["$ref"]
            key = self._store.canonical(ref)
            if key in seen:
                self._warn(f"cycle:{key}", f"$ref {ref!r} is a reference cycle")
                return {CIRCULAR_KEY: ref}
            seen.append(key)
            siblings = {**{k: v for k, v in current.items() if k != "$ref"}, **siblings}
            target = self._lookup(ref)
            if target is _MISSING:
                return {UNRESOLVED_KEY: ref, **siblings}
            current = target
        else:
            return {TRUNCATED_KEY: True}
        if siblings and isinstance(current, dict):
            return {**current, **siblings}
        return current

    # -- deep resolution --------------------------------------------------------

    def deref(self, node: Any) -> Any:
        """Return ``node`` with every ``$ref`` inlined (bounded).

        Literal data (``example``, ``default``, ``enum``…) is copied verbatim.
        The result may share sub-objects with earlier results (memoized
        reference expansions): treat it as read-only.
        """
        state = _DerefState(self.max_nodes, max(self._total_budget, 0))
        before = state.fresh
        result = self._deref(node, 0, (), state, schema_map=False)
        self._total_budget -= before - state.fresh
        if state.budget <= 0 or state.fresh <= 0:
            self._warn(
                "budget",
                "schema too large to inline completely; parts were truncated (x-truncated)",
            )
        return result

    @staticmethod
    def _truncated(state: _DerefState, *, contextual: bool = True) -> dict[str, Any]:
        """A truncation marker. ``contextual`` ones (budget) prevent memoization."""
        if contextual:
            state.taint += 1
        return {TRUNCATED_KEY: True}

    def _deref(
        self,
        node: Any,
        depth: int,
        stack: tuple[str, ...],
        state: _DerefState,
        *,
        schema_map: bool,
    ) -> Any:
        if not isinstance(node, (dict, list)):
            return node
        if depth > self.max_depth:
            self._warn(
                "depth", f"structure deeper than {self.max_depth} levels was truncated"
            )
            return self._truncated(state, contextual=False)
        if (
            isinstance(node, dict)
            and not schema_map
            and isinstance(node.get("$ref"), str)
        ):
            return self._deref_ref(node, depth, stack, state)
        if not state.take():
            return self._truncated(state)
        if isinstance(node, list):
            return [
                self._deref(v, depth + 1, stack, state, schema_map=False) for v in node
            ]
        out: dict[str, Any] = {}
        for key, value in node.items():
            if not schema_map and (key in _DATA_KEYS or key.startswith("x-")):
                out[key] = self._copy_data(value, depth + 1, state)
            else:
                out[key] = self._deref(
                    value,
                    depth + 1,
                    stack,
                    state,
                    schema_map=not schema_map and key in _SCHEMA_MAP_KEYS,
                )
        if not schema_map and "discriminator" in node:
            self._annotate_branches(node, out)
        return out

    def _deref_ref(
        self,
        node: dict[str, Any],
        depth: int,
        stack: tuple[str, ...],
        state: _DerefState,
    ) -> Any:
        ref: str = node["$ref"]
        key = self._store.canonical(ref)
        siblings = {k: v for k, v in node.items() if k != "$ref"}
        if key in stack:
            state.taint += 1
            resolved: Any = {CIRCULAR_KEY: ref}
        elif len(stack) >= self.max_ref_nesting:
            self._warn(
                "nesting",
                f"$ref expansion deeper than {self.max_ref_nesting} nested references was truncated",
            )
            resolved = self._truncated(state, contextual=False)
        else:
            resolved = self._annotated(ref, self._expand(ref, key, depth, stack, state))
        if siblings and isinstance(resolved, dict):
            extra = self._deref(siblings, depth + 1, stack, state, schema_map=False)
            if isinstance(extra, dict) and not is_marker(extra):
                resolved = {**resolved, **extra}
        return resolved

    def _expand(
        self, ref: str, key: str, depth: int, stack: tuple[str, ...], state: _DerefState
    ) -> Any:
        memo_key = (key, len(stack), depth)
        cached = self._memo.get(memo_key)
        if cached is not None:
            value, size = cached
            if size <= state.budget:
                state.budget -= size
                return value
            return self._truncated(state)
        target = self._lookup(ref)
        if target is _MISSING:
            return {UNRESOLVED_KEY: ref}
        taint, budget = state.taint, state.budget
        value = self._deref(target, depth + 1, (*stack, key), state, schema_map=False)
        if state.taint == taint:  # context-free result: safe to share
            self._memo[memo_key] = (value, budget - state.budget)
        return value

    def _copy_data(self, node: Any, depth: int, state: _DerefState) -> Any:
        if not isinstance(node, (dict, list)):
            return node
        if depth > self.max_depth:
            return None
        if not state.take():
            state.taint += 1
            return None
        if isinstance(node, list):
            return [self._copy_data(v, depth + 1, state) for v in node]
        return {k: self._copy_data(v, depth + 1, state) for k, v in node.items()}


def iter_refs(document: Any) -> Iterator[str]:
    """Yield every ``$ref`` string in ``document`` (iteratively)."""
    for node in _iter_dicts(document):
        ref = node.get("$ref")
        if isinstance(ref, str):
            yield ref


async def fetch_remote_documents(
    document: Any,
    *,
    fetch: Fetch,
    source_dir: Path | None = None,
    source_url: str | None = None,
    max_documents: int = 32,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[dict[str, Any], list[str]]:
    """Pre-fetch every ``http(s)`` document reachable through ``$ref`` chains.

    Only call this when the user explicitly allowed remote references; every
    request goes through ``fetch`` (the engine passes a scope-checked fetcher).
    Local files reachable from the root are walked too (with the usual
    confinement), so remote references inside them are found.

    Returns:
        ``(documents, warnings)``; pass ``documents`` as ``remote_documents``.
    """
    store = _DocumentStore(
        document,
        source_dir=source_dir,
        source_url=source_url,
        remote_documents=None,
        max_bytes=max_bytes,
        max_documents=max_documents * 2,
    )
    fetched: dict[str, Any] = {}
    warnings: list[str] = []
    seen: set[str] = set()
    queue: list[Any] = [document]
    while queue:
        current = queue.pop()
        for ref in list(iter_refs(current)):
            try:
                uri, _ = store.split(ref)
            except _RefFailure:
                continue
            if uri is None or uri in seen:
                continue
            seen.add(uri)
            if _scheme(uri) in _REMOTE_SCHEMES:
                if len(fetched) >= max_documents:
                    warnings.append(
                        f"not fetching {uri}: more than {max_documents} remote documents"
                    )
                    continue
                try:
                    text = await fetch(uri)
                    loaded = load_document_any(text, max_bytes=max_bytes, source=uri)
                except SpecError as exc:
                    warnings.append(f"remote $ref {uri} not loaded: {exc}")
                    continue
                except Exception as exc:  # fetcher failures must not abort parsing
                    warnings.append(
                        f"remote $ref {uri} not loaded: {type(exc).__name__}: {exc}"
                    )
                    continue
                fetched[uri] = store.add_remote(uri, loaded)
                queue.append(fetched[uri])
            else:
                try:
                    queue.append(store.get(uri))
                except _RefFailure:
                    continue
    return fetched, warnings


__all__ = [
    "CIRCULAR_KEY",
    "DISCRIMINATOR_VALUE_KEY",
    "TRUNCATED_KEY",
    "UNRESOLVED_KEY",
    "RefResolver",
    "fetch_remote_documents",
    "is_marker",
    "iter_refs",
]
