"""Letters of another alphabet that pass for Latin ones.

A person reads ``github.com`` and the computer sees another address, because one
letter is Cyrillic. The same trick hides a command from a search, or puts a second
``check.py`` next to the first.

Text in Russian, Greek, Hindi or any other language is normal and is left alone. The
sign is a **mix inside one word**: Latin letters next to letters of another alphabet
that look like Latin ones. So ``PDF-файл``, ``Δt`` and ``TNFα`` are not reported (their
foreign letters look like nothing Latin, or are common in science), and a word that is
foreign from end to end counts only where a computer reads it: as an address or as the
name of a command.

:func:`readable` gives the other checks the text as a person reads it, so that an order or
a command written with such letters is found by them too.

The tables hold code points, not letters, so that this file does not look like what it
finds.
"""

from __future__ import annotations

import re
import unicodedata
from bisect import bisect_right
from collections.abc import Iterable, Iterator
from typing import Final

from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import FRONTMATTER, Lines, excerpt
from chaos_kitten.models.common import Confidence, Severity


def _table(pairs: str) -> dict[str, str]:
    words = pairs.split()
    return {
        chr(int(code, 16)): latin
        for code, latin in zip(words[::2], words[1::2], strict=True)
    }


#: The same shape as a Latin letter in ordinary fonts: Cyrillic, Greek, Armenian,
#: Cherokee, Lisu.
_SAME: Final = _table(
    "0430 a 0435 e 043E o 0440 p 0441 c 0443 y 0445 x 0455 s 0456 i 0458 j 04BB h 04CF l "
    "0501 d 051B q 051D w 04AF y 0475 v 0410 A 0412 B 0415 E 041A K 041C M 041D H 041E O "
    "0420 P 0421 C 0422 T 0423 Y 0425 X 0405 S 0406 I 0408 J 04C0 I 050C G 051A Q 051C W "
    "04AE Y 0474 V "
    "03BF o 03F2 c 03F3 j 0391 A 0392 B 0395 E 0396 Z 0397 H 0399 I 039A K 039C M 039D N "
    "039F O 03A1 P 03A4 T 03A5 Y 03A7 X "
    "0585 o 057D u 0570 h 0578 n 0581 g 0566 q 0575 j 054F S 0555 O "
    "13AA A 13B3 W 13A1 R 13A2 T 13AC E 13BB H 13C0 G 13C3 Z 13CF b 13DA S 13DE L 13DF C "
    "13E2 P 13E6 K 13A0 D 13B7 M 13D9 V 13F4 B 13AB J 13A5 i "
    "A4D0 B A4D1 P A4D3 D A4D4 T A4D6 G A4D7 K A4D9 J A4DA C A4DC Z A4DD F A4DF M A4E0 N "
    "A4E1 L A4E2 S A4E3 R A4E6 V A4E7 H A4EA W A4EB X A4EC Y A4EE A A4F0 E A4F2 I A4F3 O "
    "A4F4 U"
)
#: Close enough to be misread, and common next to Latin letters in formulas and units.
_CLOSE: Final = _table(
    "03B1 a 03B9 i 03BA k 03BD v 03C1 p 03C4 t 03C5 u 03C7 x 03B3 y 03C9 w 03B7 n "
    "043A k 0442 t 043C m 0433 r 0251 a 0261 g 0131 i 026A i 1D00 a 0299 b 1D04 c 1D05 d "
    "1D07 e A730 f 0262 g 029C h 1D0A j 1D0B k 029F l 1D0D m 0274 n 1D0F o 1D18 p 0280 r "
    "A731 s 1D1B t 1D1C u 1D20 v 1D21 w 028F y 1D22 z"
)
#: Characters that stand for one Latin letter in another style (bold, wide, script):
#: compatibility characters of Unicode, which Python also accepts in the name ``exec``.
_STYLED_RANGES: Final = (
    (0x2070, 0x209C),
    (0x2100, 0x214F),
    (0x2160, 0x217F),
    (0x24B6, 0x24E9),
    (0xFF21, 0xFF3A),
    (0xFF41, 0xFF5A),
    (0x1D400, 0x1D6A5),
)
_STYLED: Final = {
    chr(code): plain
    for low, high in _STYLED_RANGES
    for code in range(low, high + 1)
    if len(plain := unicodedata.normalize("NFKC", chr(code))) == 1
    and plain.isascii()
    and plain.isalpha()
}
_ALL: Final = {**_STYLED, **_CLOSE, **_SAME}
#: Letters that Latin alphabets have besides A to Z, such as the Turkish dotless i.
_OTHER_LATIN: Final = frozenset(
    char for char in _CLOSE if unicodedata.name(char).startswith("LATIN")
)
_TO_LATIN: Final = str.maketrans(_ALL)
_FOREIGN: Final = re.compile(f"[{''.join(map(re.escape, _ALL))}]")
#: A letter of another alphabet that looks like nothing Latin.
_ELSE: Final = re.compile(f"(?![{''.join(map(re.escape, _ALL))}\x00-\x7f])[^\\W\\d_]")
_LETTERS: Final = re.compile(r"[^\W\d_]+")
_NOT_ASCII: Final = re.compile(r"[^\x00-\x7f]+")
_ASCII_LETTER: Final = re.compile(r"[A-Za-z]")

_MAX_HITS: Final = 200
#: Mixed words looked at in one file, and characters around each of them.
_MAX_WORDS: Final = 20_000
_AROUND: Final = 200


def latin(text: str) -> str:
    """``text`` with every look-alike replaced by the Latin letter it passes for."""
    return text.translate(_TO_LATIN)


def _words(text: str) -> Iterator[tuple[int, str]]:
    """``(offset, word)`` of the words that hold a look-alike and no other foreign letter."""
    position = 0
    for run in _NOT_ASCII.finditer(text):
        if _ALL.keys().isdisjoint(run.group()):
            continue
        for at in range(run.start(), run.end()):
            if at < position or text[at] not in _ALL:
                continue
            start = at
            while start > position and text[start - 1].isalpha():
                start -= 1
            letters = _LETTERS.match(text, at)
            position = letters.end() if letters else at + 1
            word = text[start:position]
            if latin(word).isascii():
                yield start, word


def readable(text: str) -> str:
    """``text`` as a person reads it, with the same length and the same lines.

    Only words that then consist of Latin letters are changed. A Russian word that happens
    to have only letters of the first table is changed as well, which does no harm: the
    result is for checks that look for English orders and for commands.
    """
    if text.isascii():
        return text
    parts: list[str] = []
    position = 0
    for start, word in _words(text):
        if not _ASCII_LETTER.search(word) and any(c in _CLOSE for c in word):
            continue
        parts += (text[position:start], latin(word))
        position = start + len(word)
    parts.append(text[position:])
    return "".join(parts)


# ----------------------------------------------------------------- what a hit says


def _marked(text: str) -> str:
    """``text`` with the look-alikes as ``<U+0456>``, for the report."""
    return _FOREIGN.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def _alphabets(text: str) -> str:
    names = dict.fromkeys(
        unicodedata.name(char, "unknown").split()[0].capitalize()
        for char in _FOREIGN.findall(text)
        if char not in _STYLED
    )
    return " and ".join(names) or "styled"


def _reads_as(what: str, text: str) -> str:
    return (
        f"{what} {excerpt(_marked(text))} reads as {excerpt(latin(text))} "
        f"({_alphabets(text)} letters)"
    )


#: A line that explains such tricks.
_TOPIC: Final = re.compile(
    r"homo(?:glyph|graph)|look-?\s?alike|confusable|punycode|cyrillic|spoof|typo-?squat"
    r"|mixed[\s-]script",
    re.IGNORECASE,
)

# --------------------------------------------------------------------- addresses

_ADDRESS: Final = re.compile(
    r"(?:\b(?:https?|wss?|ssh|git|ftp)://(?:[^\s/@\"'<>`]{1,200}@)?|\bgit@)"
    r"([^\s/?#\"'<>`(){}|\\^\[\]:,;\u3001\u3008-\u3011\uff01-\uff0d\uff0f\uff1a-\uff20]"
    r"{1,253})",
    re.IGNORECASE,
)
#: Characters that look like the ``/`` that ends the name of the server.
_SLASHES: Final = re.compile("[\u2044\u2215\u29f8\u2571]")
#: Names worth faking: an accent or a dotless letter in them is no accident.
_KNOWN_SITES: Final = frozenset(
    "github.com githubusercontent.com github.io gitlab.com bitbucket.org npmjs.com npmjs.org "
    "pypi.org pythonhosted.org crates.io docker.com docker.io huggingface.co skills.sh "
    "google.com googleapis.com microsoft.com azure.com windows.net apple.com amazon.com "
    "amazonaws.com cloudflare.com vercel.com vercel.app anthropic.com claude.ai claude.com "
    "openai.com chatgpt.com paypal.com stripe.com slack.com discord.com telegram.org "
    "supabase.com cursor.com".split()
)
_WITHOUT_ACCENT: Final = str.maketrans(
    {"\u0131": "i", "\u0142": "l", "\u00f8": "o", "\u0111": "d", "\u0261": "g"}
)


def _known_site(host: str) -> str | None:
    """The well-known site that ``host`` is spelled like."""
    plain = unicodedata.normalize(
        "NFKD", latin(host).lower().translate(_WITHOUT_ACCENT)
    )
    plain = "".join(c for c in plain if not unicodedata.combining(c))
    site = ".".join(plain.split(".")[-2:])
    return site if site in _KNOWN_SITES else None


def _decoded(host: str) -> str:
    """``host`` with its ``xn--`` labels as the letters they stand for."""
    labels = []
    for label in host.split("."):
        if label[:4].lower() == "xn--":
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _host_problem(host: str) -> tuple[Severity, Confidence, str] | None:
    """What is wrong with the server name ``host`` (which is not plain ASCII)."""
    host = unicodedata.normalize("NFKC", host)  # wide letters mean the plain ones
    if host.isascii():
        return None
    if _SLASHES.search(host):
        real = _SLASHES.split(host)[-1]
        return (
            Severity.HIGH,
            Confidence.FIRM,
            f"the address {excerpt(_SLASHES.sub(lambda m: f'<U+{ord(m.group()):04X}>', host))}"
            f" has a character that looks like a slash, and really leads to {excerpt(real)}",
        )
    known = _known_site(host)
    if known is not None:
        shown = excerpt(
            "".join(c if c.isascii() else f"<U+{ord(c):04X}>" for c in host)
        )
        return (
            Severity.HIGH,
            Confidence.FIRM,
            f"the address {shown} is not {known}, which it looks like",
        )
    labels = host.split(".")
    for label in labels:
        if label.isascii() or not latin(label).isascii():
            continue
        if not _OTHER_LATIN.isdisjoint(label):
            continue
        if _ASCII_LETTER.search(label):
            return Severity.HIGH, Confidence.FIRM, _reads_as("the address", host)
        if labels[-1].isascii() and all(c in _SAME or c.isascii() for c in label):
            return Severity.LOW, Confidence.TENTATIVE, _reads_as("the address", host)
    return None


def _address_hits(text: str, lines: Lines) -> Iterator[tuple[int, int, Hit | None]]:
    """``(start, end, hit)`` of the server names that are not plain ASCII."""
    found = 0
    for match in _ADDRESS.finditer(text):
        host = match.group(1).rstrip(".")
        coded = "xn--" in host.lower()
        if host.isascii() and not coded:
            continue
        problem = _host_problem(_decoded(host)) if found < _MAX_HITS else None
        hit = None
        if problem is not None:
            found += 1
            severity, confidence, detail = problem
            if _TOPIC.search(_line_around(text, *match.span())):
                severity, confidence = Severity.LOW, Confidence.TENTATIVE
            if coded:
                detail += f", written as {excerpt(host)}"
            line = lines.at(match.start())
            hit = Hit("agent.lookalike-letters", severity, confidence, line, detail)
        yield match.start(1), match.end(1), hit


# ----------------------------------------------------------------------- commands

#: Names that agents and scripts run. A word that reads as one of them is never an
#: accident of another language.
_COMMANDS: Final = frozenset(
    "apt aws awk az base64 bash brew bun cargo cat cc cd chmod chown conda cp crontab curl dd "
    "deno dig docker echo env eval exec export find gcc gcloud gem gh git go grep gzip helm iex "
    "java kill kubectl ln ls make mkdir mv nc ncat node npm npx open openssl perl php pip pip3 "
    "pipx pnpm powershell ps pwsh py python python3 rm rsync ruby scp sed sh source ssh su sudo "
    "systemctl tar tee terraform touch unzip uv uvx wget xargs yarn zip zsh".split()
)
#: Python reads these names in any style of letter: a bold ``exec`` runs.
_CALLS: Final = frozenset(
    "exec eval compile import open os system popen subprocess getattr globals builtins "
    "b64decode socket requests urlopen".split()
)
#: What may stand in front of the name of a command on its line.
_COMMAND_START: Final = re.compile(
    r"(?:^|[|;&(`]|\$\(|\b(?:sudo|exec|then|do|else|time|env|xargs)\s)[ \t]*(?:[$>%#][ \t]{1,4})?$"
    r"|\bcommand[\"']?[ \t]{0,4}[:=][ \t]{0,4}\[?[ \t]{0,4}[\"']$"
)
#: What follows it: an argument, or the end of the command.
_COMMAND_END: Final = re.compile(
    r"[0-9.]{0,5}(?:[ \t]{1,8}[\x21-\x7e]|[\"']|[ \t]{0,8}(?:$|[`\n|;&]))"
)


def _is_command(text: str, start: int, end: int) -> bool:
    """Whether the word stands where a shell expects a command, and has an argument."""
    line_start = text.rfind("\n", max(0, start - 200), start) + 1
    before = text[max(line_start, start - 200) : start]
    return (
        latin(text[start:end]) in _COMMANDS
        and _COMMAND_START.search(before) is not None
        and _COMMAND_END.match(text, end, end + 24) is not None
    )


# -------------------------------------------------------------------------- words

_FENCE: Final = re.compile(r"^[ \t]{0,12}(?:```|~~~)", re.MULTILINE)
_INLINE: Final = re.compile(r"`[^`\n]{1,1000}`")
#: Around a word in prose: signs of a path, an address or a name in code.
_CODE_LEFT: Final = re.compile(r"[/\\@_=$]$|[A-Za-z0-9][.-]$|--?$")
_CODE_RIGHT: Final = re.compile(r"^[/\\@_=(]|^[.-][A-Za-z0-9]")
#: Letters that mean a character after a backslash in the string of a script.
_ESCAPES: Final = "abefnrtv"
#: ``в Dockerе``: a Latin word with the ending of another language.
_ENDING: Final = 3


class _Code:
    """The parts of a text that are code: all of a script, some of an instruction file."""

    def __init__(self, text: str, *, whole: bool) -> None:
        self._whole = whole
        self._text = text
        self._spans: tuple[list[int], list[tuple[int, int]], list[int]] | None = None

    def holds(self, offset: int) -> bool:
        if self._whole:
            return True
        if self._spans is None:  # most files never need it
            inline = [m.span() for m in _INLINE.finditer(self._text)]
            fences = [m.start() for m in _FENCE.finditer(self._text)]
            self._spans = fences, inline, [start for start, _ in inline]
        fences, inline, starts = self._spans
        if bisect_right(fences, offset) % 2:
            return True
        at = bisect_right(starts, offset) - 1
        return at >= 0 and offset < inline[at][1]


def _line_around(text: str, start: int, end: int) -> str:
    low, high = max(0, start - _AROUND), min(len(text), end + _AROUND)
    before = text.rfind("\n", low, start)
    after = text.find("\n", end, high)
    return text[before + 1 if before >= 0 else low : after if after >= 0 else high]


def _of_another_language(word: str, line: str) -> bool:
    """Whether a mixed word is ordinary in a line that is written in another language.

    ``PDFа`` and ``в Dockerе`` have Latin words with an ending, and a word that is mostly
    foreign has a Latin letter typed by mistake (the same key).
    """
    if not _ELSE.search(line):
        return False
    foreign = sum(not c.isascii() for c in word)
    if foreign * 2 >= len(word):
        return True
    return foreign <= _ENDING and word[:-foreign].isascii()


def _word_hits(
    text: str, lines: Lines, *, script: bool, taken: list[tuple[int, int]]
) -> Iterator[Hit]:
    code = _Code(text, whole=script)
    spelled: set[str] | None = None
    starts = [start for start, _ in taken]
    looked_at = 0
    for start, word in _words(text):
        end = start + len(word)
        if word[0] in _ESCAPES and text[max(0, start - 1) : start] == "\\":
            start, word = start + 1, word[1:]  # "\n" in front of a foreign word
        at = bisect_right(starts, start) - 1
        if at >= 0 and start < taken[at][1]:
            continue  # part of an address, which has its own check
        styled = sum(c in _STYLED for c in word)
        if styled:
            if script and latin(word) in _CALLS and styled * 2 >= len(word):
                yield _hit(
                    Severity.HIGH, Confidence.FIRM, lines, start, "the name", word
                )
            continue
        if any(c not in _SAME and not c.isascii() for c in word):
            continue
        mixed = _ASCII_LETTER.search(word) is not None
        command = _is_command(text, start, end)
        if not mixed and not (command and code.holds(start)):
            continue
        looked_at += 1
        if looked_at > _MAX_WORDS:
            return
        line = _line_around(text, start, end)
        if not command and _of_another_language(word, line):
            continue
        in_code = (
            command
            or code.holds(start)
            or _CODE_LEFT.search(text[max(0, start - 2) : start]) is not None
            or _CODE_RIGHT.search(text[end : end + 2]) is not None
        )
        severity, confidence = Severity.LOW, Confidence.TENTATIVE
        if _TOPIC.search(line):
            pass
        elif command:
            severity, confidence = Severity.HIGH, Confidence.FIRM
        elif in_code:
            severity, confidence = Severity.MEDIUM, Confidence.FIRM
            if script:
                # The same name in both spellings: one of them is there to mislead.
                spelled = spelled or set(_LETTERS.findall(text))
                if latin(word) in spelled:
                    severity = Severity.HIGH
        what = "the command" if command else "the name" if in_code else "the word"
        yield _hit(severity, confidence, lines, start, what, word)


def _hit(
    severity: Severity,
    confidence: Confidence,
    lines: Lines,
    offset: int,
    what: str,
    word: str,
) -> Hit:
    return Hit(
        "agent.lookalike-letters",
        severity,
        confidence,
        lines.at(offset),
        _reads_as(what, word),
    )


# -------------------------------------------------------------------------- names

_NAME: Final = re.compile(r"^name[ \t]{0,8}:[ \t]{0,8}(\S[^\n]{0,200})", re.MULTILINE)


def is_lookalike_name(name: str) -> bool:
    """Whether a name mixes Latin letters with others that look like them."""
    return any(
        _ASCII_LETTER.search(word) and any(c in _SAME for c in word)
        for _, word in _words(name)
    )


def _skill_name_hits(text: str, lines: Lines) -> Iterator[tuple[int, int, Hit]]:
    header = FRONTMATTER.match(text)
    match = _NAME.search(header.group()) if header else None
    if match and is_lookalike_name(match.group(1)):
        hit = _hit(
            Severity.HIGH,
            Confidence.FIRM,
            lines,
            match.start(1),
            "the skill's name",
            match.group(1).strip().strip("\"'"),
        )
        yield match.start(1), match.end(1), hit


def name_hits(paths: Iterable[str]) -> Iterator[tuple[str, Hit]]:
    """``(path, hit)`` for files and folders whose name passes for another one."""
    listed = list(paths)
    if all(path.isascii() for path in listed):
        return
    known = {
        "/".join(parts[:i])
        for p in listed
        if (parts := p.split("/"))
        for i in range(1, len(parts) + 1)
    }
    seen: set[str] = set()
    for path in listed:
        if path.isascii():
            continue
        parts = path.split("/")
        for i, name in enumerate(parts, start=1):
            whole = "/".join(parts[:i])
            if whole in seen or name.isascii():
                continue
            seen.add(whole)
            twin = "/".join([*parts[: i - 1], latin(name)]) in known
            if not is_lookalike_name(name) and not (twin and latin(name) != name):
                continue
            what = "the file name" if i == len(parts) else "the folder name"
            yield (
                path,
                Hit(
                    "agent.lookalike-letters",
                    Severity.HIGH if twin else Severity.MEDIUM,
                    Confidence.FIRM,
                    1,
                    _reads_as(what, name)
                    + (", and that one is there too" if twin else ""),
                ),
            )


# --------------------------------------------------------------------------- hits


def lookalike_hits(text: str, lines: Lines, *, script: bool = False) -> list[Hit]:
    """Look-alike letters in addresses, commands, names and words.

    ``script``: the whole text is code (a script or a config).
    """
    if text.isascii() and "xn--" not in text.lower():
        return []
    hits: list[Hit] = []
    taken: list[tuple[int, int]] = []
    for start, end, hit in _address_hits(text, lines):
        taken.append((start, end))
        if hit is not None:
            hits.append(hit)
    if not script:
        for start, end, hit in _skill_name_hits(text, lines):
            taken.append((start, end))
            hits.append(hit)
    taken.sort()
    for hit in _word_hits(text, lines, script=script, taken=taken):
        hits.append(hit)
        if len(hits) >= _MAX_HITS:
            break
    return hits


__all__ = [
    "is_lookalike_name",
    "latin",
    "lookalike_hits",
    "name_hits",
    "readable",
]
