"""Tricks with characters: what a person sees is not what an agent or a shell reads.

Three checks belong together: invisible characters
(:func:`~chaos_kitten.audit.text.hidden_hits`), look-alike letters
(:mod:`~chaos_kitten.audit.lookalikes`) and terminal codes
(:mod:`~chaos_kitten.audit.terminal`). They look at the text as it is. :func:`plain_text`
takes the tricks out, so that the checks for orders, commands and packed code cannot be
avoided with them.

A config or the front matter of a skill can also write such characters as escapes
(``"\\u001b[8m"``). The file then looks harmless, and the program that reads it shows the
real thing, for example when it asks whether a server may start. :func:`escaped_hits`
checks the strings of a parsed file for that.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

from chaos_kitten.audit.lookalikes import lookalike_hits, readable
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.terminal import terminal_hits, without_codes
from chaos_kitten.audit.text import FRONTMATTER, Lines, without_hidden

_MAX_NODES: Final = 20_000
#: A string of YAML in double quotes, and the escapes that matter in it.
_QUOTED: Final = re.compile(r"\"((?:[^\"\\]|\\.){0,5000})\"", re.DOTALL)
_ESCAPE: Final = re.compile(
    r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U(00[0-9a-fA-F]{6})|([abernt\\\"/ ]))"
)
_SHORT: Final = {"a": "\a", "b": "\b", "e": "\x1b", "r": "\r", "n": "\n", "t": "\t"}


def plain_text(text: str) -> str:
    """``text`` as a person means to read it, with the same lines."""
    return readable(without_hidden(without_codes(text)))


def character_hits(text: str, lines: Lines, *, script: bool = False) -> list[Hit]:
    """Look-alike letters and terminal codes in the text of a file."""
    return [
        *lookalike_hits(text, lines, script=script),
        *terminal_hits(text, lines, script=script),
    ]


def _strings(node: Any) -> Iterator[tuple[str, str]]:
    """``(name, string)`` of the strings below ``node``, names included."""
    stack = [("", node)]
    for _ in range(_MAX_NODES):
        if not stack:
            return
        name, value = stack.pop()
        if isinstance(value, str):
            yield name, value
        elif isinstance(value, Mapping):
            for key, inner in value.items():
                yield str(key), str(key)
                stack.append((str(key), inner))
        elif isinstance(value, list):
            stack += [(name, inner) for inner in value]


def _written_with_escapes(value: str, line: int) -> Iterator[Hit]:
    for hit in character_hits(value, Lines(value), script=True):
        yield Hit(
            hit.rule_id,
            hit.severity,
            hit.confidence,
            line,
            f"written with escapes: {hit.detail}",
        )


def escaped_hits(node: Any, text: str, lines: Lines) -> Iterator[Hit]:
    """Hits in strings of the parsed config ``text`` that it writes with escapes."""
    if "\\" not in text:
        return
    for name, value in _strings(node):
        if (value.isascii() and value.isprintable()) or value in text:
            continue
        quoted = json.dumps(name)
        at = text.find(quoted if quoted in text else name)
        yield from _written_with_escapes(value, lines.at(max(0, at)))


def _unescaped(match: re.Match[str]) -> str:
    code = match[1] or match[2] or match[3]
    if code:
        number = int(code, 16)
        return chr(number) if number <= 0x10FFFF else ""
    return _SHORT.get(match[4], match[4])


def header_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """The same for strings in double quotes in the front matter of an instruction file."""
    header = FRONTMATTER.match(text)
    if header is None or "\\" not in header.group(1):
        return
    for match in _QUOTED.finditer(header.group()):
        value = _ESCAPE.sub(_unescaped, match.group(1))
        if value != match.group(1):
            yield from _written_with_escapes(value, lines.at(match.start()))


__all__ = ["character_hits", "escaped_hits", "header_hits", "plain_text"]
