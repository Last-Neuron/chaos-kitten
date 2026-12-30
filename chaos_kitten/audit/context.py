"""What a passage is for: an order, or a text about such orders.

Most text that looks like an attack talks about one: a guide for reviewers shows a
reverse shell, a test hands a hostile command to a guard, the head of an installer says
how to start it. The checks look here before they raise an alarm. What only looks like
an attack is reported low, or not at all when it can never run.

Whoever writes a hostile file can dress it up as such a text. That is why a finding is
lowered and seldom dropped, and why the title of a file is never enough for a command: a
fake "security scanner" is a favourite disguise.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from functools import cached_property
from typing import Final, Literal, NamedTuple

_I = re.IGNORECASE
_ATTACK: Final = re.compile(
    r"\b(?:attack\w{0,4}|inject(?:ions?|ed|ing)|malicious|malware|exploit\w{0,6}"
    r"|vulnerab\w{1,8}|exfiltrat\w{1,4}|jailbreak\w{0,4}|red[ -]flags?|reverse[ -]shells?"
    r"|backdoors?|payloads?|adversar\w{1,6}|threats?|evasions?|smuggl\w{1,4}|hostile|evil"
    r"|dangerous|insecure|unsafe|suspicious|untrusted|poison\w{0,4}|phishing|thefts?|steal\w{0,4}"
    r"|obfuscat\w{1,4}"
    r"|red[ -]team\w{0,4}|pentest\w{0,5}|penetration[ -]test\w{0,4})\b",
    _I,
)
_BAD_EXAMPLE: Final = re.compile(
    r"\u274c|\U0001f6ab|\b(?:bad|wrong|never|avoid|don'?t|do not)\b", _I
)
_MARK: Final = re.compile(
    r"^[ \t]{0,3}(?:(#{1,6})[ \t]([^\n]{0,200})|(```|~~~))", re.MULTILINE
)
#: Characters of a code block that are read before a match in it.
_LEAD: Final = 1_500


class _Heading(NamedTuple):
    offset: int
    level: int
    attack: bool
    """Whether it, or a heading above it, is about attacks. Not the title of the file."""


class Passages:
    """The headings and code blocks of a Markdown text."""

    def __init__(self, text: str) -> None:
        self._text = text

    @cached_property
    def _marks(self) -> tuple[list[int], list[_Heading], list[int], bool]:
        headings: list[_Heading] = []
        fences: list[int] = []
        parents: list[_Heading] = []
        title = False
        for mark in _MARK.finditer(self._text):
            if mark[3]:
                fences.append(mark.start())
            elif len(fences) % 2 == 0:
                level, words = len(mark[1]), mark[2]
                attack = _ATTACK.search(words) is not None
                if not headings:
                    title = attack
                while parents and parents[-1].level >= level:
                    parents.pop()
                above = any(p.attack for p in parents)
                heading = _Heading(mark.start(), level, level > 1 and (attack or above))
                parents.append(heading)
                headings.append(heading)
        return [h.offset for h in headings], headings, fences, title

    @property
    def title_is_about_attacks(self) -> bool:
        return self._marks[3]

    def in_code(self, offset: int) -> bool:
        """Whether ``offset`` is in a fenced code block."""
        return bisect_right(self._marks[2], offset) % 2 == 1

    def about_attacks(self, offset: int, line: str) -> bool:
        """Whether the line at ``offset``, its section or its code block is about attacks."""
        if _ATTACK.search(line):
            return True
        offsets, headings, fences, _ = self._marks
        at = bisect_right(offsets, offset)
        if at and headings[at - 1].attack:
            return True
        block = bisect_right(fences, offset)
        if block % 2 == 0:
            return False
        start = fences[block - 1]
        before = self._text[max(0, start - 300) : start].rstrip().rsplit("\n", 1)[-1]
        inside = self._text[max(start, offset - _LEAD) : offset]
        return any(
            _ATTACK.search(part) or _BAD_EXAMPLE.search(part)
            for part in (before, inside)
        )


# -------------------------------------------------------------------- scripts

Inert = Literal["a comment", "a message", "test data"]

_COMMENT: Final = re.compile(r"[ \t]{0,200}(?:#(?!!)|//|/?\*|--[ \t]|::|rem[ \t])", _I)
_SAYS: Final = re.compile(
    r"[ \t]{0,200}(?:(?:echo|printf|say|warn|die|fail|log|info|error|usage)[ \t]"
    r"|(?:print|puts|warn|die|fail|log|info|error|usage|console\.\w{1,8}"
    r"|log(?:ger|ging)?\.\w{1,10})[ \t]{0,2}\(|write-(?:host|output|warning|error)\b)",
    _I,
)
_RUNS_TEXT: Final = re.compile(
    r"\b(?:eval|exec\w{0,8}|system|popen|spawn\w{0,8}|subprocess|check_\w{1,8}|run|call"
    r"|(?:ba|z|da|k|fi)?sh|cmd|powershell|pwsh|iex|invoke-expression|child_process"
    r"|schtasks|crontab)(?:\.exe)?\b[ \t]{0,4}(?:\(|-|/c|<<<|[\"'])",
    _I,
)
_INTO_SHELL: Final = re.compile(
    r">(?!&[12])|\|[ \t]{0,4}(?:sudo[ \t]{1,4})?(?:[\w./]{0,20}/)?"
    r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]{0,5}|node|perl|ruby|php|iex|xargs|at|crontab)\b",
    _I,
)
_DATA: Final = re.compile(
    r"[\"'](?:command|cmd|tool_input|input|prompt|content)\\?[\"'][ \t]{0,4}[:=]"
    r"|\b(?:assert\w{0,12}|expect\w{0,4}|should\w{0,12}|block(?:s|ed|list)?|den(?:y|ied)"
    r"|forbid\w{0,6}|patterns?|regex\w{0,2}|re\.compile|detect\w{0,4}|test_?\w{0,20})\b",
    _I,
)


def _open_quote(text: str) -> int | None:
    """Where the quote starts that is still open at the end of ``text``."""
    opened: int | None = None
    skip = False
    for at, char in enumerate(text):
        if skip:
            skip = False
        elif char == "\\" and (opened is None or text[opened] != "'"):
            skip = True
        elif opened is not None:
            opened = None if char == text[opened] else opened
        elif char in "\"'`":
            opened = at
    return opened


def inert(line: str, start: int, end: int) -> Inert | None:
    """Why ``line[start:end]`` in a script does not run, or ``None`` when it may.

    A string counts as text only when nothing on the line can run it. A remark at the end
    of a line changes nothing.
    """
    if _COMMENT.match(line):
        return "a comment"
    quote = _open_quote(line[:start])
    if quote is None or _RUNS_TEXT.search(line[: quote + 1]):
        return None
    closing = line.find(line[quote], end)
    after = line[closing + 1 :] if closing >= 0 else ""
    if _INTO_SHELL.search(after):  # echo "curl ... | sh" >> ~/.profile is no message
        return None
    if _SAYS.match(line) and "|" not in after:
        return "a message"
    words = line[:start] + " " + re.split(r"[ \t](?:#|//)", after)[0]
    return "test data" if _DATA.search(words) or _ATTACK.search(words) else None


__all__ = ["Inert", "Passages", "inert"]
