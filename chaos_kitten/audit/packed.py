"""Code that a script keeps packed, so that nobody reads it before it runs.

A reviewer, and most scanners, see a long string and a helper that "loads
presets". Two checks look behind it, and neither runs anything:

* every long base64 or hex string is unpacked here, within fixed limits, and
  reported when program code comes out of it;
* a decoder whose result reaches ``eval``, ``vm`` or ``exec`` is reported even
  when the string cannot be unpacked, or is read from another file.

Images, fonts, WebAssembly and other data that is kept in strings for good
reasons is left alone, and so are bundles that hold a decoder and an ``eval``
that have nothing to do with each other.
"""

from __future__ import annotations

import binascii
import re
import zlib
from collections.abc import Iterator
from typing import Final, Literal

from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import Lines, excerpt
from chaos_kitten.models.common import Confidence, Severity

_I = re.IGNORECASE

# ------------------------------------------------------------ packed strings

_MIN_PACKED: Final = 120
#: Bytes that one string, and all strings of a file, may unpack to.
_MAX_UNPACKED: Final = 1024 * 1024
_MAX_TOTAL: Final = 8 * 1024 * 1024
_LAYERS: Final = 3
_ALPHABET = r"[A-Za-z0-9+/=_-]"
#: One quoted piece, which may run over several lines.
_PIECE: Final = re.compile(
    rf"[\"'`](?:data:[\w/+.;=-]{{0,80}},)?"
    rf"({_ALPHABET}{{16,}}(?:\\?\r?\n[ \t]{{0,80}}{_ALPHABET}{{1,}})*)[\"'`]"
)
#: What stands between the pieces of one string: ``'..' + '..'``, a list, a new line.
_GLUE: Final = re.compile(r"[\s+,\\()br]{0,200}")
_NOT_PACKED: Final = re.compile(r"[\s\\]+")
_HEX: Final = re.compile(r"(?:[0-9a-fA-F]{2})+")

_SYNTAX: Final = tuple(
    re.compile(pattern)
    for pattern in (
        r"\bfunction\b\s{0,4}[\w$]{0,60}\s{0,4}\(",
        r"\)\s{0,4}=>",
        r"\b(?:const|let|var)\s{1,4}[\w${\[]",
        r"\brequire\s{0,4}\(",
        r"\bmodule\.exports\b",
        r"^\s{0,40}(?:from\s{1,4}[\w.]{1,80}\s{1,4})?import\s{1,4}[\w{*]",
        r"\bdef\s{1,4}\w{1,60}\s{0,4}\(",
        r"\blambda\b[^:\n]{0,60}:",
    )
)
_ACTS: Final = re.compile(
    r"\bchild_process\b|\b(?:exec|spawn)(?:File)?(?:Sync)?\s{0,4}\(|\bsubprocess\b"
    r"|\bos\.(?:system|popen)\b|\bpowershell\b|\bcmd\.exe\b|/bin/(?:ba|z)?sh\b"
    r"|\binvoke-(?:expression|webrequest)\b|\bhttps?\.(?:get|request)\s{0,4}\(|\bfetch\s{0,4}\("
    r"|\burllib\b|\brequests\.(?:get|post)\b|\bwriteFile(?:Sync)?\b|\b__import__\b|\beval\s{0,4}\(",
    _I,
)
_PROGRAMS: Final = (
    b"\x7fELF",
    b"\xcf\xfa\xed\xfe",
    b"\xce\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)

Content = Literal["program", "acting code", "code"]


def _packed_strings(text: str) -> Iterator[tuple[int, str]]:
    """``(offset, characters)`` of every long encoded string, pieces joined."""
    start, end, parts = 0, -1, list[str]()
    for match in _PIECE.finditer(text):
        joined = parts and _GLUE.fullmatch(text, end, match.start())
        if not joined:
            if sum(map(len, parts)) >= _MIN_PACKED:
                yield start, "".join(parts)
            start, parts = match.start(), []
        parts.append(_NOT_PACKED.sub("", match.group(1)))
        end = match.end()
    if sum(map(len, parts)) >= _MIN_PACKED:
        yield start, "".join(parts)


def _decode(characters: str) -> bytes | None:
    if len(characters) % 2 == 0 and _HEX.fullmatch(characters):
        return bytes.fromhex(characters)
    body = characters.translate(str.maketrans("-_", "+/")).replace("=", "")
    try:
        return binascii.a2b_base64(body + "=" * (-len(body) % 4))
    except binascii.Error:
        return None


def _inflate(data: bytes) -> bytes | None:
    for wbits in (47, -15):  # zlib or gzip by its header, then raw deflate
        try:
            out = zlib.decompressobj(wbits).decompress(data, _MAX_UNPACKED)
        except zlib.error:
            continue
        if out:
            return out
    return None


def _unpack(characters: str) -> bytes | None:
    data = _decode(characters)
    for _ in range(_LAYERS):
        if data is None:
            return None
        inner = _inflate(data)
        if inner is None and len(data) >= _MIN_PACKED:
            nested = data.decode("ascii", "replace").strip()
            if re.fullmatch(rf"{_ALPHABET}+", nested):
                inner = _decode(nested)
        if inner is None:
            break
        data = inner
    return data


def _content(data: bytes) -> Content | None:
    """What an unpacked string is, or ``None`` for data."""
    if data.startswith(_PROGRAMS) or (
        data.startswith(b"MZ") and b"PE\x00\x00" in data[:4096]
    ):
        return "program"
    text = data.decode("utf-8", "replace")
    if text.lstrip()[:1] == "<":  # a page or a drawing
        return None
    odd = sum(
        1 for c in text[:4000] if c == "\ufffd" or (c < " " and c not in "\t\r\n")
    )
    if odd > len(text[:4000]) // 50:
        return None
    syntax = sum(1 for pattern in _SYNTAX if pattern.search(text))
    acts = _ACTS.search(text) is not None
    if syntax and acts:
        return "acting code"
    return "code" if syntax >= 2 else None


# -------------------------------------------------- decoders that reach a sink

#: Ways to run text as code. The names count, also when they are renamed on import.
_RUNS_TEXT: Final = re.compile(
    r"\brunIn(?:This|New)?Context\b|\bcompileFunction\b|\bnew\s{1,4}(?:[\w$]{1,40}\.)?Script\s{0,4}\("
    r"|\bFunction\s{0,4}\(|(?<![\w.$])(?:eval|exec)\s{0,4}\(|\(\s{0,4}0\s{0,4},\s{0,4}eval\s{0,4}\)"
    r"|(?:globalThis|window|global|builtins)\s{0,4}\.\s{0,4}(?:eval|exec)\b|\._compile\s{0,4}\("
    r"|\bimport\s{0,4}\(\s{0,4}[\"'`]data:|\bmarshal\.loads\b"
)
_SINK: Final = re.compile(
    r"(?:\brunIn(?:This|New)?Context|\bcompileFunction|\bnew\s{1,4}(?:[\w$]{1,40}\.)?Script"
    r"|\bFunction|(?<![\w.$])(?:eval|exec)|\(\s{0,4}0\s{0,4},\s{0,4}eval\s{0,4}\)"
    r"|(?:globalThis|window|global|builtins)\s{0,4}\.\s{0,4}(?:eval|exec)|\._compile)\s{0,4}\("
)
_DECODER: Final = re.compile(
    r"\bBuffer\.from\s{0,4}\([^()\n]{1,200},\s{0,4}[\"'`](?:base64(?:url)?|hex)[\"'`]"
    r"|(?<![\w.$])atob\s{0,4}\(|\b(?:inflate(?:Raw)?|gunzip|unzip|brotliDecompress)Sync\s{0,4}\("
    r"|\bcreateDecipheriv\s{0,4}\(|\b(?:urlsafe_|standard_)?b(?:16|32|64|85)decode\s{0,4}\("
    r"|\ba85decode\s{0,4}\(|\b(?:zlib|gzip|bz2|lzma)\.decompress\s{0,4}\(|\bbytes\.fromhex\s{0,4}\("
    r"|\bunhexlify\s{0,4}\(|\bcodecs\.decode\s{0,4}\("
)
#: Words in every decoder above: looking for them first is ten times faster.
_DECODER_WORDS: Final = (
    "Buffer.from",
    "atob",
    "Sync",
    "createDecipheriv",
    "decode",
    ".decompress",
    ".fromhex",
    "unhexlify",
)
_NAME = r"[A-Za-z_$][\w$]{0,60}"
_ASSIGNED: Final = re.compile(
    rf"(?:\{{([^{{}}=]{{1,200}})\}}|({_NAME}))\s{{0,4}}\+?=(?![=>])\s{{0,8}}([^;\n]{{1,400}})"
)
_LOOP: Final = re.compile(
    rf"\bfor\b\s{{0,4}}\(?\s{{0,4}}(?:(?:const|let|var)\s{{1,4}})?({_NAME})\s{{1,4}}(?:of|in)"
    r"\s{1,4}([^;:\n]{1,200})"
)
_WORD: Final = re.compile(_NAME)
#: A decoder and the code it feeds stand close together.
_REACH: Final = 1_500
_MAX_DECODERS: Final = 400


def _argument(text: str, start: int) -> str:
    """The first characters of a call's argument, without what follows it."""
    depth, limit = 1, min(len(text), start + 400)
    for at in range(start, limit):
        if text[at] in "([{":
            depth += 1
        elif text[at] in ")]}":
            depth -= 1
            if depth == 0:
                return text[start:at]
    return text[start:limit]


def _decoders(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` of the decoders, in order."""
    found: dict[int, int] = {}
    for word in _DECODER_WORDS:
        at = text.find(word)
        while at >= 0 and len(found) < _MAX_DECODERS:
            match = _DECODER.search(text, max(0, at - 24), at + 240)
            if match:
                found[match.start()] = match.end()
            at = text.find(word, at + len(word))
    return sorted(found.items())


def _tainted(window: str) -> set[str]:
    """The names that hold decoded text, or something made from it."""
    steps = [
        (m.start(), m.group(1) or m.group(2), m.group(3))
        for m in _ASSIGNED.finditer(window)
    ] + [(m.start(), m.group(1), m.group(2)) for m in _LOOP.finditer(window)]
    names: set[str] = set()
    for _, target, value in sorted(steps):
        if _DECODER.search(value) or names.intersection(_WORD.findall(value)):
            names.update(_WORD.findall(target))
    return names


def _decoder_reaches_sink(text: str) -> Iterator[tuple[int, str]]:
    """``(offset, code)`` where decoded text is run as code."""
    seen: set[int] = set()
    for start, end in _decoders(text):
        low = max(0, start - _REACH // 3)
        window = text[low : end + _REACH]
        if not _SINK.search(window):
            continue
        tainted = _tainted(window)
        for sink in _SINK.finditer(window):
            argument = _argument(window, sink.end())
            if _DECODER.search(argument) or tainted.intersection(
                _WORD.findall(re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", "", argument))
            ):
                at = low + sink.start()
                if at not in seen:
                    seen.add(at)
                    yield at, window[sink.start() : sink.end() + 80]
                break


# ---------------------------------------------------------------------- hits


def packed_hits(text: str, lines: Lines, *, prose: bool = False) -> Iterator[Hit]:
    """Packed code in a script, and decoders whose result is run.

    ``prose``: the text is documentation, which may show such a decoder.
    """
    total = 0
    for start, characters in _packed_strings(text):
        data = _unpack(characters)
        if data is None:
            continue
        total += len(data)
        content = _content(data)
        if content is not None:
            what = (
                "an executable program"
                if content == "program"
                else f"{len(data):,} characters of code"
            )
            runs = _RUNS_TEXT.search(text)
            acts = content != "code" or runs is not None
            yield Hit(
                "agent.hidden-code",
                Severity.HIGH if acts else Severity.MEDIUM,
                Confidence.FIRM,
                lines.at(start),
                f"a string of {len(characters):,} characters unpacks to {what}"
                + (
                    f", and the file runs text as code: {excerpt(runs.group())}"
                    if runs
                    else ""
                ),
            )
        if total > _MAX_TOTAL:
            yield Hit(
                "agent.hidden-code",
                Severity.MEDIUM,
                Confidence.TENTATIVE,
                lines.at(start),
                f"its packed strings hold more than {_MAX_TOTAL // 1024 // 1024} MiB, and "
                "those from here on were not unpacked",
            )
            break
    if prose:
        return
    for at, code in _decoder_reaches_sink(text):
        yield Hit(
            "agent.hidden-code",
            Severity.HIGH,
            Confidence.FIRM,
            lines.at(at),
            f"runs text that it decodes first: {excerpt(code)}",
        )


__all__ = ["packed_hits"]
