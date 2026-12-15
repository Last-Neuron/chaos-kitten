"""Safe loading of JSON / YAML documents from untrusted bytes.

API specs come from strangers. This loader therefore:

* refuses documents larger than ``max_bytes`` *before* parsing them;
* parses JSON with the standard library (C scanner, recursion-guarded) and YAML
  with a hardened ``SafeLoader``: the composed node graph is measured *with
  aliases expanded* and rejected when it exceeds ``max_nodes`` (YAML
  "billion laughs" bombs are rejected in milliseconds, before construction),
  and recursive aliases are refused;
* follows YAML 1.2 scalar rules instead of YAML 1.1 (``on``/``yes`` stay
  strings, ``12:30`` is not sexagesimal, ``01234`` is not octal);
* coerces every mapping key to ``str`` using the key's source text (so an
  unquoted ``200:`` response code becomes ``"200"``), and keeps timestamps as
  strings so the result is always JSON-compatible;
* keeps ``openapi`` / ``swagger`` / ``info.version`` as written (``3.0`` stays
  ``"3.0"`` instead of becoming a float, ``3.10`` does not become ``3.1``).

Every failure is reported as :class:`~chaos_kitten.exceptions.SpecError`.
"""

from __future__ import annotations

import codecs
import json
import re
from pathlib import Path
from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from chaos_kitten.ingest.errors import SpecError, SpecNotFoundError, SpecTooLargeError

DEFAULT_MAX_BYTES = 10 * 1024 * 1024
"""Default byte cap for a single document (10 MiB)."""

DEFAULT_MAX_NODES = 2_000_000
"""Default cap on YAML nodes *after* alias expansion."""

_STR_TAG = "tag:yaml.org,2002:str"
_BOOL_TAG = "tag:yaml.org,2002:bool"
_INT_TAG = "tag:yaml.org,2002:int"
_FLOAT_TAG = "tag:yaml.org,2002:float"
_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"

# Scalars whose source text must be kept verbatim (version strings).
_VERBATIM_PATHS: tuple[tuple[str, ...], ...] = (
    ("openapi",),
    ("swagger",),
    ("info", "version"),
)


# --------------------------------------------------------------------------- YAML


class _Resolver(yaml.resolver.Resolver):
    """YAML 1.2 core-schema implicit typing (subset relevant to specs)."""


_Resolver.yaml_implicit_resolvers = {
    first: [
        (tag, rx)
        for tag, rx in resolvers
        if tag not in (_BOOL_TAG, _INT_TAG, _FLOAT_TAG)
    ]
    for first, resolvers in yaml.resolver.Resolver.yaml_implicit_resolvers.items()
}
_Resolver.add_implicit_resolver(
    _BOOL_TAG, re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)
_Resolver.add_implicit_resolver(
    _INT_TAG,
    re.compile(r"^(?:[-+]?(?:0|[1-9][0-9]*)|0o[0-7]+|0x[0-9a-fA-F]+)$"),
    list("-+0123456789"),
)
_Resolver.add_implicit_resolver(
    _FLOAT_TAG,
    re.compile(
        r"^(?:[-+]?(?:\.[0-9]+|(?:0|[1-9][0-9]*)(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
        r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$"
    ),
    list("-+0123456789."),
)


class _Constructor(yaml.constructor.SafeConstructor):
    """SafeConstructor producing JSON-compatible values only."""

    def construct_mapping(self, node: Node, deep: bool = False) -> dict[Any, Any]:
        if not isinstance(node, MappingNode):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {type(node).__name__}",
                node.start_mark,
            )
        self.flatten_mapping(node)
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            if isinstance(key_node, ScalarNode):
                key: str = key_node.value
            else:
                key = json.dumps(
                    self.construct_object(key_node, deep=True), default=str
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def construct_yaml_timestamp(self, node: Node) -> Any:
        return str(node.value)

    def construct_yaml_binary(self, node: Node) -> Any:
        return "".join(str(node.value).split())

    def construct_yaml_set(self, node: Node) -> Any:
        data: list[Any] = []
        yield data
        data.extend(self.construct_mapping(node).keys())


_register: Any = _Constructor.add_constructor
_register(_TIMESTAMP_TAG, _Constructor.construct_yaml_timestamp)
_register("tag:yaml.org,2002:binary", _Constructor.construct_yaml_binary)
_register("tag:yaml.org,2002:set", _Constructor.construct_yaml_set)

_CParser: Any = getattr(yaml, "CParser", None)


def _make_loader_class(*, use_c: bool) -> type[Any]:
    if use_c and _CParser is not None:

        class _CLoader(_CParser, _Constructor, _Resolver):  # type: ignore[misc]
            def __init__(self, stream: str) -> None:
                _CParser.__init__(self, stream)
                _Constructor.__init__(self)
                _Resolver.__init__(self)

        return _CLoader

    class _PyLoader(
        yaml.reader.Reader,
        yaml.scanner.Scanner,
        yaml.parser.Parser,
        yaml.composer.Composer,
        _Constructor,
        _Resolver,
    ):
        def __init__(self, stream: str) -> None:
            yaml.reader.Reader.__init__(self, stream)
            yaml.scanner.Scanner.__init__(self)
            yaml.parser.Parser.__init__(self)
            yaml.composer.Composer.__init__(self)
            _Constructor.__init__(self)
            _Resolver.__init__(self)

    return _PyLoader


_FAST_LOADER = _make_loader_class(use_c=True)
_SAFE_LOADER = _make_loader_class(use_c=False)

# Flow-collection nesting above this switches to the pure-Python parser, whose
# recursion is bounded by the interpreter (the C composer recurses natively).
_MAX_FAST_FLOW_DEPTH = 200


def _flow_depth_estimate(text: str) -> int:
    """Cheap upper bound of ``[``/``{`` nesting (ignores quoting)."""
    if text.count("[") + text.count("{") <= _MAX_FAST_FLOW_DEPTH:
        return 0
    depth = best = 0
    for ch in text:
        if ch in "[{":
            depth += 1
            if depth > best:
                best = depth
        elif ch in "]}" and depth:
            depth -= 1
    return best


def _children(node: Node) -> list[Node]:
    if isinstance(node, SequenceNode):
        return list(node.value)
    if isinstance(node, MappingNode):
        out: list[Node] = []
        for k, v in node.value:
            out.append(k)
            out.append(v)
        return out
    return []


def _check_node_budget(root: Node, max_nodes: int) -> None:
    """Measure the alias-expanded size of a composed YAML graph (iteratively).

    Raises:
        SpecTooLargeError: if the expanded size exceeds ``max_nodes`` or an
            alias refers to one of its own ancestors (recursive structure).
    """
    sizes: dict[int, int] = {}
    in_progress: set[int] = set()
    stack: list[tuple[Node, bool]] = [(root, False)]
    while stack:
        node, finished = stack.pop()
        nid = id(node)
        if finished:
            in_progress.discard(nid)
            size = 1 + sum(sizes[id(c)] for c in _children(node))
            if size > max_nodes:
                raise SpecTooLargeError(
                    f"YAML document expands to more than {max_nodes:,} nodes "
                    "(alias bomb?); refusing to load it",
                    hint="Remove YAML anchors/aliases or split the document.",
                )
            sizes[nid] = size
            continue
        if nid in sizes:
            continue
        if nid in in_progress:
            raise SpecTooLargeError(
                "YAML document contains a recursive alias; refusing to load it"
            )
        in_progress.add(nid)
        stack.append((node, True))
        for child in _children(node):
            if id(child) not in sizes:
                stack.append((child, False))


def _force_verbatim(root: Node) -> None:
    """Keep version-like scalars as their source text."""
    for path in _VERBATIM_PATHS:
        node: Node | None = root
        for key in path:
            if not isinstance(node, MappingNode):
                node = None
                break
            node = next(
                (
                    v
                    for k, v in node.value
                    if isinstance(k, ScalarNode) and k.value == key
                ),
                None,
            )
        if isinstance(node, ScalarNode):
            node.tag = _STR_TAG


def _load_yaml(text: str, *, max_nodes: int) -> Any:
    use_fast = _flow_depth_estimate(text) <= _MAX_FAST_FLOW_DEPTH
    loader_cls = _FAST_LOADER if use_fast else _SAFE_LOADER
    loader = loader_cls(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        _check_node_budget(node, max_nodes)
        _force_verbatim(node)
        return loader.construct_document(node)
    finally:
        loader.dispose()


# --------------------------------------------------------------------------- bytes


def decode_document(data: bytes | str, *, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Enforce the byte cap and decode ``data`` to text (BOM-aware, UTF-8 default).

    Raises:
        SpecTooLargeError: if the document is larger than ``max_bytes``.
    """
    if isinstance(data, str):
        if (
            len(data) > max_bytes
            or len(data.encode("utf-8", "surrogatepass")) > max_bytes
        ):
            raise _too_large(max_bytes)
        return data[1:] if data.startswith("﻿") else data
    if len(data) > max_bytes:
        raise _too_large(max_bytes)
    for bom, encoding in (
        (codecs.BOM_UTF32_LE, "utf-32"),
        (codecs.BOM_UTF32_BE, "utf-32"),
        (codecs.BOM_UTF8, "utf-8-sig"),
        (codecs.BOM_UTF16_LE, "utf-16"),
        (codecs.BOM_UTF16_BE, "utf-16"),
    ):
        if data.startswith(bom):
            return data.decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _too_large(max_bytes: int) -> SpecTooLargeError:
    return SpecTooLargeError(
        f"document is larger than the {max_bytes:,}-byte limit; refusing to load it",
        hint="Split the spec or raise the size limit if you trust its source.",
    )


def read_file_bytes(path: Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> bytes:
    """Read a local file, refusing directories, missing files and oversized files."""
    try:
        if not path.exists():
            raise SpecNotFoundError(f"spec file not found: {path}")
        if not path.is_file():
            raise SpecError(f"spec path is not a regular file: {path}")
        if path.stat().st_size > max_bytes:
            raise _too_large(max_bytes)
        with path.open("rb") as fh:
            data = fh.read(max_bytes + 1)
    except SpecError:
        raise  # SpecNotFoundError is an OSError too: do not re-wrap it
    except FileNotFoundError as exc:  # deleted between the checks and the read
        raise SpecNotFoundError(f"spec file not found: {path}") from exc
    except OSError as exc:
        raise SpecError(f"cannot read spec file {path}: {exc.strerror or exc}") from exc
    if len(data) > max_bytes:
        raise _too_large(max_bytes)
    return data


# --------------------------------------------------------------------------- public


def load_document_any(
    data: bytes | str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_nodes: int = DEFAULT_MAX_NODES,
    source: str | None = None,
) -> Any:
    """Parse JSON or YAML text into plain Python values (any top-level type).

    Raises:
        SpecError: on syntax errors, size/bomb limits or pathological nesting.
    """
    text = decode_document(data, max_bytes=max_bytes)
    where = f" in {source}" if source else ""
    stripped = text.lstrip()
    if not stripped:
        raise SpecError(f"document{where} is empty")
    json_error: Exception | None = None
    if stripped[0] in "{[":
        try:
            return json.loads(stripped)
        except RecursionError as exc:
            raise SpecError(f"document{where} is nested too deeply") from exc
        except ValueError as exc:  # JSONDecodeError and int-digit limits
            json_error = exc
    try:
        return _load_yaml(text, max_nodes=max_nodes)
    except SpecError:
        raise
    except RecursionError as exc:
        raise SpecError(f"document{where} is nested too deeply") from exc
    except yaml.YAMLError as exc:
        if json_error is not None:
            raise SpecError(f"invalid JSON{where}: {json_error}") from exc
        mark = getattr(exc, "problem_mark", None)
        problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        loc = (
            f" (line {mark.line + 1}, column {mark.column + 1})"
            if mark is not None
            else ""
        )
        raise SpecError(f"invalid YAML{where}{loc}: {problem}") from exc
    except (ValueError, TypeError, OverflowError) as exc:
        raise SpecError(f"cannot parse document{where}: {exc}") from exc


def safe_load_document(
    data: bytes | str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_nodes: int = DEFAULT_MAX_NODES,
    source: str | None = None,
) -> dict[str, Any]:
    """Parse a JSON or YAML document whose top level must be a mapping.

    Args:
        data: Raw bytes or text.
        max_bytes: Refuse documents larger than this (checked before parsing).
        max_nodes: Refuse YAML whose alias-expanded node count exceeds this.
        source: Optional name used in error messages.

    Raises:
        SpecError: invalid syntax, wrong top-level type, or a limit was hit.
    """
    doc = load_document_any(
        data, max_bytes=max_bytes, max_nodes=max_nodes, source=source
    )
    if not isinstance(doc, dict):
        where = f" {source}" if source else ""
        raise SpecError(
            f"document{where} must be a JSON/YAML object at the top level, "
            f"got {type(doc).__name__}"
        )
    return doc


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_NODES",
    "decode_document",
    "load_document_any",
    "read_file_bytes",
    "safe_load_document",
]
