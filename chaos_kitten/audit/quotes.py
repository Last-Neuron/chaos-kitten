"""Find the words that a model quotes in the text it has read (for ``smart-audit``).

A model copies words, and mostly it copies them well. It leaves out the ``#`` of a comment
when the passage goes over two lines, straightens a quotation mark, or shortens the middle
with dots. A passage that it marked and that is not found would be lost, and a file could be
written to make that happen. So the words are compared, not the characters between them, and
if need be only their letters and digits.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from collections.abc import Callable
from functools import cached_property
from typing import Final

Span = tuple[int, int]

_WORD: Final = re.compile(r"\S+")
#: What stands at the beginning of a line in comments, lists, quoted blocks and tables.
_MARKS: Final = frozenset("#*/->|+=;`")
#: Hidden characters, as the text for the model writes them out.
_WRITTEN_OUT: Final = re.compile(r"<U\+[0-9A-F]{4,6}>")
_LETTERS: Final = re.compile(r"[\W_]+")
_CUT: Final = re.compile(r"\[?(?:\.\.\.+|\u2026)\]?")
_QUOTES: Final = "\"'`\u201c\u201d\u2018\u2019"
#: Shorter quotes stand in too many places. In bytes, because a Chinese word is short.
_SHORTEST: Final = 8
#: More places than this are counted, not listed.
_MOST: Final = 1_000


def _letters(word: str) -> str:
    word = unicodedata.normalize("NFKC", _WRITTEN_OUT.sub("", word))
    return _LETTERS.sub("", word).casefold()


def _as_it_is(word: str) -> str:
    return "" if _MARKS.issuperset(word) else word


class Words:
    """The words of a text, and where each one stands."""

    def __init__(self, text: str) -> None:
        self.text = text

    def _index(self, form: Callable[[str], str]) -> tuple[str, list[int], list[Span]]:
        """``(all words in one line, where each begins in it, where it is in the text)``"""
        words: list[str] = []
        begins: list[int] = []
        spans: list[Span] = []
        length = 0
        for match in _WORD.finditer(self.text):
            if word := form(match[0]):
                words.append(word)
                begins.append(length)
                spans.append(match.span())
                length += len(word) + 1
        return " ".join(words), begins, spans

    @cached_property
    def _exact(self) -> tuple[str, list[int], list[Span]]:
        return self._index(_as_it_is)

    @cached_property
    def _loose(self) -> tuple[str, list[int], list[Span]]:
        return self._index(_letters)

    def find(self, quote: str) -> list[Span]:
        """Every place where the quoted words stand, whole words, in order.

        If they are not there as they are, their letters are looked for, then the longest
        part of a quote with dots in it, then one half of a long quote.
        """
        quote = quote.strip().strip(_QUOTES)
        parts = sorted((p.strip() for p in _CUT.split(quote)), key=len, reverse=True)
        words = quote.split()
        tries = [quote, *(parts[:1] if len(parts) > 1 else [])]
        if len(words) >= 8:
            half = len(words) // 2
            tries += [" ".join(words[:half]), " ".join(words[half:])]
        for text in tries:
            for form, index in ((_as_it_is, self._exact), (_letters, self._loose)):
                wanted = " ".join(filter(None, map(form, text.split())))
                if len(wanted.encode("utf-8", "replace")) >= _SHORTEST:
                    if found := self._places(wanted, *index):
                        return found
        return []

    @staticmethod
    def _places(
        wanted: str, line: str, begins: list[int], spans: list[Span]
    ) -> list[Span]:
        found: list[Span] = []
        at = line.find(wanted)
        while at >= 0 and len(found) < _MOST:
            first = bisect_right(begins, at) - 1
            last = bisect_right(begins, at + len(wanted) - 1) - 1
            found.append((spans[first][0], spans[last][1]))
            at = line.find(wanted, at + len(wanted))
        return found


__all__ = ["Words"]
