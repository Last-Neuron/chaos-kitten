"""RFC 6901 JSON Pointer helpers shared by the ``$ref`` resolver and request builder."""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote


def escape_token(token: str) -> str:
    """Escape one reference token (``~`` -> ``~0``, ``/`` -> ``~1``)."""
    return token.replace("~", "~0").replace("/", "~1")


def unescape_token(token: str) -> str:
    """Inverse of :func:`escape_token`."""
    return token.replace("~1", "/").replace("~0", "~")


def split_pointer(pointer: str, *, url_fragment: bool = False) -> list[str]:
    """Split ``/a/b~1c`` into ``["a", "b/c"]``.

    ``""`` (the whole document) yields ``[]``. With ``url_fragment`` the
    pointer is first percent-decoded, as required for ``#/...`` URI fragments.

    Raises:
        ValueError: if a non-empty pointer does not start with ``/``.
    """
    if url_fragment:
        pointer = unquote(pointer)
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValueError(f"invalid JSON pointer {pointer!r}: must start with '/'")
    return [unescape_token(t) for t in pointer[1:].split("/")]


def join_pointer(tokens: list[str]) -> str:
    """Build a pointer string from unescaped tokens (``[]`` -> ``""``)."""
    return "".join("/" + escape_token(t) for t in tokens)


def _index(token: str, length: int, *, allow_end: bool = False) -> int:
    if token == "-" and allow_end:  # noqa: S105 - JSON-Patch "end of array" token
        return length
    if not (token.isascii() and token.isdigit()) or (
        len(token) > 1 and token.startswith("0")
    ):
        raise KeyError(f"invalid array index {token!r}")
    idx = int(token)
    if idx > length or (idx == length and not allow_end):
        raise KeyError(f"array index {idx} out of range")
    return idx


def resolve_pointer(document: Any, tokens: list[str]) -> Any:
    """Return the value at ``tokens`` inside ``document``.

    Raises:
        KeyError: if any step does not exist.
    """
    node = document
    for token in tokens:
        if isinstance(node, dict):
            if token not in node:
                raise KeyError(token)
            node = node[token]
        elif isinstance(node, list):
            node = node[_index(token, len(node))]
        else:
            raise KeyError(token)
    return node


def set_pointer(document: Any, tokens: list[str], value: Any) -> Any:
    """Set ``value`` at ``tokens`` in place and return the (possibly new) root.

    Missing object members are created (JSON-Patch ``add`` semantics); missing
    (or scalar) intermediate object members become objects. ``-`` appends to
    an array.

    Raises:
        KeyError: for an invalid array index or when the root is a scalar.
    """
    if not tokens:
        return value
    node = document
    for i, token in enumerate(tokens):
        last = i == len(tokens) - 1
        if isinstance(node, dict):
            if last:
                node[token] = value
            else:
                child = node.get(token)
                if not isinstance(child, (dict, list)):
                    child = {}
                    node[token] = child
                node = child
        elif isinstance(node, list):
            idx = _index(token, len(node), allow_end=last)
            if last:
                if idx == len(node):
                    node.append(value)
                else:
                    node[idx] = value
            else:
                node = node[idx]
        else:
            raise KeyError(f"cannot descend into a scalar at {token!r}")
    return document
