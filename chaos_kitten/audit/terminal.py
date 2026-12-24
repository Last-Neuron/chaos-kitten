"""Terminal codes: text that disappears when a file is printed in a terminal.

A file can hold the codes that programs use to colour their output, move the cursor or
clear a line. ``cat SKILL.md`` obeys them, so a person can be shown another text than the
one the agent reads. Colours alone hide nothing and are not reported. To tell the two
apart, :func:`terminal_hits` follows the codes on a small screen of its own, and reports
the text that a person would not see:

* printed over, or erased;
* printed as concealed, or in the colour of its background;
* placed in a code that shows nothing, such as the title of the window.

It also reports what does more than hide: a link that shows one address and opens another,
and codes that write to the clipboard, save a file or make the terminal type an answer.

Only codes that are in the file count. A script that prints such codes when it runs is
ordinary (every progress bar does), and its source shows them as ``\\033[2K``.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Final, Literal
from urllib.parse import urlsplit

from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import Lines, excerpt
from chaos_kitten.models.common import Confidence, Severity

#: Escape, backspace, a carriage return inside a line, and the one-character forms of
#: ``ESC [`` and ``ESC ]``. Text that was decoded wrongly is full of the latter two, so
#: they count only in front of a complete code.
_CODE: Final = re.compile(
    r"(?P<csi>(?:\x1b\[|\x9b(?=[0-?]{1,16}[@-~]))(?P<args>[0-?]{0,4096})[ -/]{0,4}(?P<final>[@-~]))"
    r"|(?P<osc>\x1b\]|\x9d(?=\d{1,4};))"
    r"|(?P<string>\x1b[PX^_])"
    r"|\x1b[ -/]{0,2}(?P<esc>[0-Z\\`-~])"
    r"|(?P<back>\x08+)"
    r"|(?P<cr>\r+(?![\r\n]))"
)
_STARTS: Final = re.compile("[\x1b\x9b\x9d\x08]|\r(?![\r\n])")
#: What ends a string such as a window title. Terminals give up at a cancel character.
_STRING_END: Final = re.compile("\x07|\x1b\\\\|\x9c|[\x18\x1a]")
_CONTROLS: Final = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

#: The screen that the codes are followed on. Longer lines are wrapped.
_WIDTH: Final = 200
_HEIGHT: Final = 60
#: Codes followed in one file, and characters of one string.
_MAX_CODES: Final = 100_000
_MAX_STRING: Final = 4_096
#: Hidden letters and digits from which it is no accident.
_MANY: Final = 8
#: Characters on a line of a packed script.
_PACKED_LINE: Final = 2_000
#: Characters between two hidden parts that are shown as one, and parts looked at.
_GAP: Final = 4
_MAX_SHOWN: Final = 600
_MAX_NOTES: Final = 50

Colour = tuple[object, ...]
Reason = Literal["erased", "invisible", "in a code"]
_REASONS: Final[dict[Reason, str]] = {
    "erased": "terminal codes erase or overwrite this text, so a person does not see it",
    "invisible": "terminal codes make this text invisible",
    "in a code": "text inside a terminal code, which shows nothing",
}


@dataclass
class _Screen:
    """What is visible: ``rows[row][column]`` is an offset in the text."""

    rows: dict[int, dict[int, int]] = field(default_factory=dict)
    row: int = 0
    column: int = 0
    top: int = 0


class _Terminal:
    """Follows the codes of one text and collects what they hide."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.hidden: dict[Reason, list[int]] = {
            "erased": [],
            "invisible": [],
            "in a code": [],
        }
        self.notes: list[tuple[int, Severity, Confidence, str]] = []
        self.complete = True
        self._screen = _Screen()
        self._behind: _Screen | None = None
        self._saved = (0, 0)
        self._colour: Colour | None = None
        self._background: Colour | None = None
        self._concealed = False
        self._link: tuple[int, str] | None = None
        self._run()

    # ------------------------------------------------------------- the text

    def _run(self) -> None:
        position = 0
        for count, match in enumerate(_CODE.finditer(self.text)):
            if match.start() < position:
                continue  # inside a string that was read as a whole
            if count >= _MAX_CODES:
                self.complete = False
                return
            self._print(position, match.start())
            position = match.end()
            if match["csi"]:
                self._csi(match["final"], match["args"], match.start())
            elif match["osc"] or match["string"]:
                position = self._string(
                    match.start(), match.end(), osc=bool(match["osc"])
                )
            elif match["back"]:
                self._move(column=self._screen.column - len(match["back"]))
            elif match["cr"]:
                self._move(column=0)
            else:
                self._escape(match["esc"])
        self._print(position, len(self.text))

    def _print(self, start: int, end: int) -> None:
        screen, text = self._screen, self.text
        unseen = self._concealed or (
            self._colour is not None and self._colour == self._background
        )
        for at in range(start, end):
            char = text[at]
            if char == "\n":
                self._new_line()
                continue
            if char == "\t":
                screen.column = min(_WIDTH - 1, (screen.column // 8 + 1) * 8)
                continue
            if char < " " or "\x7f" <= char <= "\x9f":
                continue
            if screen.column >= _WIDTH:
                self._new_line()
            row = screen.rows.setdefault(screen.row, {})
            before = row.get(screen.column)
            if before is not None and text[before] != char:
                self.hidden["erased"].append(before)
            if unseen:
                self.hidden["invisible"].append(at)
                row.pop(screen.column, None)
            else:
                row[screen.column] = at
            wide = not char.isascii() and unicodedata.east_asian_width(char) in "WF"
            screen.column += 2 if wide else 1

    def _new_line(self) -> None:
        screen = self._screen
        screen.row += 1
        screen.column = 0
        if screen.row >= screen.top + _HEIGHT:
            screen.rows.pop(screen.top, None)
            screen.top += 1

    def _move(self, row: int | None = None, column: int | None = None) -> None:
        screen = self._screen
        if row is not None:
            screen.row = max(screen.top, min(screen.top + _HEIGHT - 1, row))
        if column is not None:
            screen.column = max(0, min(_WIDTH - 1, column))

    def _erase(self, row: int, low: int = 0, high: int = _WIDTH) -> None:
        cells = self._screen.rows.get(row)
        if not cells:
            return
        gone = [column for column in cells if low <= column < high]
        self.hidden["erased"] += [cells.pop(column) for column in gone]

    def _erase_rows(self, low: int, high: int) -> None:
        for row in [r for r in self._screen.rows if low <= r < high]:
            self.hidden["erased"] += self._screen.rows.pop(row).values()

    # ------------------------------------------------------------- the codes

    def _escape(self, final: str) -> None:
        screen = self._screen
        if final == "c":
            self._erase_rows(screen.top, screen.top + _HEIGHT)
            self._move(screen.top, 0)
            self._colour = self._background = None
            self._concealed = False
        elif final == "7":
            self._saved = (screen.row, screen.column)
        elif final == "8":
            self._move(*self._saved)
        elif final == "M":
            self._move(row=screen.row - 1)
        elif final in "DE":
            self._new_line()

    def _csi(self, final: str, args: str, at: int) -> None:
        screen = self._screen
        row, column = screen.row, screen.column
        numbers = [int(n) if n else 0 for n in re.findall(r"\d{1,5}|(?<=;)(?=;)", args)]
        first = numbers[0] if numbers else 0
        steps = max(1, first)
        if final == "m":
            if not args.startswith((">", "?", "<", "=")):
                self._colours(args)
        elif final in "AF":
            self._move(row - steps, 0 if final == "F" else None)
        elif final in "BEe":
            self._move(row + steps, 0 if final == "E" else None)
        elif final in "Ca":
            self._move(column=column + steps)
        elif final == "D":
            self._move(column=column - steps)
        elif final in "G`":
            self._move(column=steps - 1)
        elif final == "d":
            self._move(row=screen.top + steps - 1)
        elif final in "Hf":
            across = numbers[1] if len(numbers) > 1 else 1
            self._move(screen.top + steps - 1, max(1, across) - 1)
        elif final == "K":
            low, high = ((column, _WIDTH), (0, column + 1), (0, _WIDTH))[min(first, 2)]
            self._erase(row, low, high)
        elif final in "XP":
            self._erase(row, column, column + steps)
        elif final == "M":
            self._erase_rows(row, row + steps)
        elif final == "J":
            if first in (0, 1):
                self._erase(row, *((column, _WIDTH) if first == 0 else (0, column + 1)))
            if first != 1:
                self._erase_rows(
                    row + 1 if first == 0 else screen.top, screen.top + _HEIGHT
                )
            else:
                self._erase_rows(screen.top, row)
        elif final == "s":
            self._saved = (row, column)
        elif final == "u":
            self._move(*self._saved)
        elif final in "hl" and re.fullmatch(r"\?(?:47|1047|1049)", args):
            self._other_screen(final == "h")
        elif final in "cn" and first in (0, 5, 6):
            self._note(at, Severity.LOW, Confidence.TENTATIVE, _ANSWERS)
        elif final == "t" and first in (20, 21):
            self._note(at, Severity.HIGH, Confidence.FIRM, _TYPES_TITLE)

    def _other_screen(self, enter: bool) -> None:
        if enter and self._behind is None:
            self._behind, self._screen = self._screen, _Screen()
        elif not enter and self._behind is not None:
            for cells in self._screen.rows.values():
                self.hidden["erased"] += cells.values()
            self._screen, self._behind = self._behind, None

    def _colours(self, args: str) -> None:
        words = [int(n) if n else 0 for n in re.split("[;:]", args)[:64] if len(n) < 6]
        i = 0
        while i < len(words):
            code = words[i]
            if code == 0:
                self._colour = self._background = None
                self._concealed = False
            elif code in (8, 28):
                self._concealed = code == 8
            elif code in (38, 48):
                colour, used = _extended(words[i + 1 :])
                if code == 38:
                    self._colour = colour
                else:
                    self._background = colour
                i += used
            elif 30 <= code <= 37 or 90 <= code <= 97:
                self._colour = ("indexed", code - 30 if code < 90 else code - 82)
            elif 40 <= code <= 47 or 100 <= code <= 107:
                self._background = ("indexed", code - 40 if code < 100 else code - 92)
            elif code == 39:
                self._colour = None
            elif code == 49:
                self._background = None
            i += 1

    # ------------------------------------------------------------ the strings

    def _string(self, start: int, body: int, *, osc: bool) -> int:
        """Read a string such as a title from ``body`` on; returns where it ends."""
        end = _STRING_END.search(self.text, body, body + _MAX_STRING)
        if end is None:
            stop = min(len(self.text), body + _MAX_STRING)
            self.hidden["in a code"] += range(body, stop)
            self._note(
                start,
                Severity.HIGH,
                Confidence.FIRM,
                "a terminal code that is never closed: a terminal shows nothing after it",
            )
            return stop
        payload = self.text[body : end.start()]
        number, _, value = payload.partition(";")
        if osc and number == "8":
            self._follow_link(start, end.end(), value)
        elif osc and number == "52":
            self._note(start, Severity.HIGH, Confidence.FIRM, _clipboard(value))
        elif osc and number == "1337":
            detail = f"a code that makes iTerm2 act: {excerpt(value)}"
            self._note(start, Severity.HIGH, Confidence.FIRM, detail)
        else:
            self.hidden["in a code"] += range(body, end.start())
        return end.end()

    def _follow_link(self, start: int, end: int, value: str) -> None:
        opened, address = self._link, value.partition(";")[2]
        self._link = (end, address) if address else None
        if opened is None:
            return
        at, target = opened
        shown = without_codes(self.text[at:start][:_MAX_STRING]).strip()
        named = _host_in(shown)
        real = _host_in(target)
        if named and real and not _same_site(named, real):
            detail = f"a link that shows {excerpt(shown)} and opens {excerpt(target)}"
            self._note(at, Severity.HIGH, Confidence.FIRM, detail)
        else:
            detail = f"a link that hides its address: {excerpt(shown)} opens {excerpt(target)}"
            self._note(at, Severity.LOW, Confidence.TENTATIVE, detail)

    def _note(
        self, at: int, severity: Severity, confidence: Confidence, detail: str
    ) -> None:
        if len(self.notes) < _MAX_NOTES:
            self.notes.append((at, severity, confidence, detail))


_ANSWERS: Final = (
    "a code that asks the terminal for an answer, which it types on the command line"
)
_TYPES_TITLE: Final = (
    "a code that makes the terminal type the title of its window on the command line"
)


def _extended(words: list[int]) -> tuple[Colour | None, int]:
    """The colour after ``38`` or ``48``, and how many numbers it takes."""
    if len(words) >= 2 and words[0] == 5:
        return ("indexed", words[1]), 2
    if len(words) >= 4 and words[0] == 2:
        return ("rgb", *(value // 12 for value in words[1:4])), 4
    return None, len(words)


def _clipboard(value: str) -> str:
    data = value.partition(";")[2]
    if data == "?":
        return "a code that reads the clipboard"
    try:
        copied = base64.b64decode(data, validate=False).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        copied = data
    return f"a code that puts text on the clipboard: {excerpt(copied)}"


_URL: Final = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,20}://[^\s\"'<>]{1,2000}", re.IGNORECASE
)
#: ``github.com`` or ``example.tld/path`` without a scheme. ``README.md`` is a file.
_BARE: Final = re.compile(
    r"(?<![\w/.@-])((?:[^\W_][\w-]{0,62}\.){1,8}"
    r"(?:(?:com|org|net|io|dev|ai|app|co|gov|edu|cloud|info|me|uk|de|in)(?![\w.-])"
    r"|[^\W\d_]{2,24}(?=/)))",
    re.IGNORECASE,
)


def _host_in(text: str) -> str | None:
    """The server that ``text`` names, if it names one."""
    address = _URL.search(text)
    if address:
        try:
            return (urlsplit(address.group()).hostname or "").lower() or None
        except ValueError:
            return None
    bare = _BARE.search(text)
    return bare.group(1).lower() if bare else None


def _same_site(one: str, other: str) -> bool:
    return one == other or one.endswith("." + other) or other.endswith("." + one)


# --------------------------------------------------------------------------- text


def without_codes(text: str) -> str:
    """``text`` without terminal codes; what a code carries as text stays.

    The number of lines stays the same, so the other checks can use the result.
    """
    if not _STARTS.search(text):
        return text
    text = _CODE.sub(lambda m: " " if m["cr"] else "", text)
    return _CONTROLS.sub("", text)


def _stretches(text: str, offsets: list[int]) -> str:
    """The text at ``offsets``, with small gaps filled so that it can be read."""
    parts: list[str] = []
    start = before = offsets[0]
    for at in [*offsets[1:_MAX_SHOWN], len(text) + _GAP]:
        if at - before > _GAP:
            parts.append(text[start : before + 1])
            start = at
        before = at
    return " ... ".join(parts)


def _hidden_hits(terminal: _Terminal, lines: Lines, *, script: bool) -> Iterator[Hit]:
    text = terminal.text
    for reason, found in terminal.hidden.items():
        offsets = sorted(set(found))
        letters = [at for at in offsets if text[at].isalnum()]
        if not letters:
            continue
        first, last = lines.at(letters[0]), lines.at(letters[-1])
        many = len(letters) >= _MANY and not (
            script and len(lines.content(letters[0])) > _PACKED_LINE
        )
        yield Hit(
            "agent.terminal-codes",
            Severity.HIGH if many else Severity.LOW,
            Confidence.FIRM if many else Confidence.TENTATIVE,
            first,
            f"{_REASONS[reason]}: {excerpt(_stretches(text, offsets))}"
            + (f" (to line {last})" if last != first else ""),
        )


def terminal_hits(text: str, lines: Lines, *, script: bool = False) -> list[Hit]:
    """Text that terminal codes in the file hide, and codes that do more than colour.

    ``script``: the text is code. A packed bundle, with thousands of characters on a line,
    can hold such codes as data, and nobody reads it in a terminal: there they are low.
    """
    if not _STARTS.search(text):
        return []
    if "\n" not in text and "\x1b" not in text and text.count("\r") > 2:
        detail = "lines that end like on an old Mac: a terminal shows only the last one"
        return [
            Hit("agent.terminal-codes", Severity.LOW, Confidence.TENTATIVE, 1, detail)
        ]
    terminal = _Terminal(text)
    hits = [*_hidden_hits(terminal, lines, script=script)]
    hits += [
        Hit("agent.terminal-codes", severity, confidence, lines.at(at), detail)
        for at, severity, confidence, detail in terminal.notes
    ]
    if not terminal.complete:
        hits.append(
            Hit(
                "agent.terminal-codes",
                Severity.MEDIUM,
                Confidence.TENTATIVE,
                1,
                f"more than {_MAX_CODES:,} terminal codes: only the first were followed",
            )
        )
    return hits


__all__ = ["terminal_hits", "without_codes"]
