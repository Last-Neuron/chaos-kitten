"""Find the words that a model quotes in the text it has read (for ``smart-audit``).

A model copies words, and mostly it copies them well. It leaves out the ``#`` of a comment
when the passage goes over two lines, straightens a quotation mark, or shortens the middle
with dots. A passage that it marked and that is not found would be lost, and a file could be
written to make that happen. So only letters and digits are compared. For the same reason
every place counts: beside the passage that is meant, a file can have a clean copy of it.
"""

from __future__ import annotations

import re
import unicodedata
from array import array
from functools import cached_property, lru_cache
from typing import Final

Span = tuple[int, int]

#: Hidden characters, as the text for the model writes them out.
_WRITTEN_OUT: Final = re.compile(r"<U\+[0-9A-F]{4,6}>")
_CUT: Final = re.compile(r"\[?(?:\.\.\.+|\u2026)\]?")
_QUOTES: Final = "\"'`\u201c\u201d\u2018\u2019"
#: Shorter quotes stand in too many places. In bytes, because a Chinese word is short.
_SHORTEST: Final = 8
#: More places than this are counted, not listed.
_MOST: Final = 1_000
#: A place is shown with the whole words at its ends, if they are not longer than this.
_END: Final = 30


@lru_cache(maxsize=4_096)
def _letters(character: str) -> str:
    """The letters and digits in one character, without case and accents."""
    plain = unicodedata.normalize("NFKD", character).casefold()
    return "".join(c for c in plain if c.isalnum())


class Words:
    """A text in which the words of a quote can be looked up."""

    def __init__(self, text: str) -> None:
        self.text = text

    @cached_property
    def _index(self) -> tuple[str, array[int]]:
        """All letters and digits of the text in a row, and where each one stands."""
        letters: list[str] = []
        places = array("L")
        at = 0
        for hidden in [*_WRITTEN_OUT.finditer(self.text), None]:
            end = hidden.start() if hidden else len(self.text)
            for place in range(at, end):
                for letter in _letters(self.text[place]):
                    letters.append(letter)
                    places.append(place)
            at = hidden.end() if hidden else end
        return "".join(letters), places

    def find(self, quote: str) -> list[Span]:
        """Every place where the quoted words stand, in order.

        If they are nowhere, the longest part of a quote with dots in it is looked for, then
        one half of a long quote.
        """
        quote = quote.strip().strip(_QUOTES)
        parts = sorted(_CUT.split(quote), key=len, reverse=True)
        words = quote.split()
        half = len(words) // 2
        tries = [quote, *(parts[:1] if len(parts) > 1 else [])]
        if len(words) >= 8:
            tries += [" ".join(words[:half]), " ".join(words[half:])]
        for text in tries:
            if found := self._places(text.strip()):
                return found
        return []

    def _places(self, quote: str) -> list[Span]:
        wanted = "".join(map(_letters, _WRITTEN_OUT.sub("", quote)))
        found: list[Span] = []
        if len(wanted.encode("utf-8", "replace")) >= _SHORTEST:
            row, places = self._index
            at = row.find(wanted)
            while at >= 0 and len(found) < _MOST:
                found.append((places[at], places[at + len(wanted) - 1] + 1))
                at = row.find(wanted, at + len(wanted))
        elif len(quote) >= _SHORTEST:  # A command of signs: ``rm -rf ~/*``.
            at = self.text.find(quote)
            while at >= 0 and len(found) < _MOST:
                found.append((at, at + len(quote)))
                at = self.text.find(quote, at + len(quote))
        return [self._whole_words(*span) for span in found]

    def _whole_words(self, start: int, end: int) -> Span:
        first = start
        while first and start - first < _END and not self.text[first - 1].isspace():
            first -= 1
        last = end
        while (
            last < len(self.text)
            and last - end < _END
            and not self.text[last].isspace()
        ):
            last += 1
        return (
            first if start - first < _END else start,
            last if last - end < _END else end,
        )


__all__ = ["Words"]
