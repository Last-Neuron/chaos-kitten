"""Helpers for showing untrusted text (target responses, payloads) safely.

Nothing here produces markup. These functions normalise hostile strings —
invisible/control characters, bidi overrides ("Trojan Source"), huge bodies —
into plain text and small structures. Escaping is the job of each output
format: Jinja2 autoescape for HTML, :mod:`chaos_kitten.reporting.markdown` for
Markdown and ElementTree for XML.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlsplit

__all__ = [
    "Excerpt",
    "Segment",
    "code_segments",
    "excerpt",
    "highlight",
    "json_text",
    "neutralize",
    "paragraphs",
    "safe_url",
    "shorten",
    "xml_safe",
]

# C0/C1 controls except TAB and LF (CR is handled separately).
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
# Bidirectional overrides/isolates and zero-width marks that can visually
# reorder or hide text in a report (CVE-2021-42574 style spoofing).
_BIDI_RE = re.compile("[​-‏‪-‮⁦-⁩﻿]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
# Characters that are not allowed in XML 1.0 documents at all.
_XML_INVALID_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")

MIN_NEEDLE = 2
MAX_NEEDLES = 50
MAX_NEEDLE_LEN = 300
MAX_HITS = 500


def _visible_escape(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    if code <= 0xFF:
        return f"\\x{code:02x}"
    return f"\\u{code:04x}"


def neutralize(text: str | None) -> str:
    """Return ``text`` with invisible and control characters made visible.

    Newlines and tabs are kept; CRLF becomes LF; other controls, lone
    surrogates and bidi/zero-width characters become ``\\xNN`` / ``\\uNNNN``
    escapes so they can neither corrupt the output nor hide content.
    """
    if not text:
        return ""
    out = text.replace("\r\n", "\n").replace("\r", "\\r")
    out = _CONTROL_RE.sub(_visible_escape, out)
    out = _BIDI_RE.sub(_visible_escape, out)
    return _SURROGATE_RE.sub(_visible_escape, out)


def json_text(value: Any, *, indent: int | None = None) -> str:
    """``json.dumps`` keeping non-ASCII text readable, but always UTF-8 encodable.

    Decoded JSON may hold lone UTF-16 surrogates (``"\\ud800"`` escapes in a
    hostile response or a fuzz payload); those cannot be written as UTF-8, so
    the text then falls back to ASCII ``\\uXXXX`` escapes, which is also exactly
    what the executor put on the wire.
    """
    text = json.dumps(value, indent=indent, ensure_ascii=False)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(value, indent=indent, ensure_ascii=True)
    return text


def xml_safe(text: str | None) -> str:
    """Neutralise ``text`` and drop anything XML 1.0 cannot represent."""
    return _XML_INVALID_RE.sub("", neutralize(text))


def shorten(text: str | None, limit: int) -> str:
    """Single-line, length-capped version of ``text`` (for titles, table cells)."""
    flat = " ".join(neutralize(text).split())
    if len(flat) <= limit:
        return flat
    return flat[: max(0, limit - 1)].rstrip() + "…"


@dataclass(frozen=True)
class Excerpt:
    """A window into a (possibly huge) text."""

    text: str
    omitted_before: int = 0
    omitted_after: int = 0

    @property
    def truncated(self) -> bool:
        return bool(self.omitted_before or self.omitted_after)


def _usable_needles(needles: Iterable[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for needle in needles:
        if not isinstance(needle, str):
            continue
        n = needle[:MAX_NEEDLE_LEN]
        if len(n.strip()) < MIN_NEEDLE or n.lower() in seen:
            continue
        seen.add(n.lower())
        out.append(n)
        if len(out) >= MAX_NEEDLES:
            break
    return out


def excerpt(text: str | None, limit: int, *, focus: Sequence[str] = ()) -> Excerpt:
    """Cut ``text`` down to ``limit`` characters.

    When a ``focus`` string (a matched signature, the payload) appears beyond
    the first ``limit`` characters, the window is moved so it is visible.
    """
    text = text or ""
    if limit <= 0 or len(text) <= limit:
        return Excerpt(text)
    start = 0
    lowered = text.lower()
    positions = [
        lowered.find(n.lower()) for n in _usable_needles(focus) if n.lower() in lowered
    ]
    if positions:
        first = min(positions)
        if first + MAX_NEEDLE_LEN > limit:
            start = max(0, min(first - limit // 3, len(text) - limit))
            # Prefer starting at a line boundary when one is close.
            newline = text.rfind("\n", max(0, start - 200), start)
            if newline != -1:
                start = newline + 1
    end = min(len(text), start + limit)
    return Excerpt(text[start:end], omitted_before=start, omitted_after=len(text) - end)


@dataclass(frozen=True)
class Segment:
    """A run of text; ``hit`` marks matched (highlighted) or code runs."""

    text: str
    hit: bool = False


def highlight(text: str, needles: Iterable[str]) -> list[Segment]:
    """Split ``text`` into segments, flagging case-insensitive needle matches.

    Needles are matched literally (``re.escape``), longest first, and the
    number of highlighted runs is capped so a pathological response cannot
    blow up the report.
    """
    usable = sorted(_usable_needles(needles), key=len, reverse=True)
    if not text or not usable:
        return [Segment(text)] if text else []
    pattern = re.compile("|".join(re.escape(n) for n in usable), re.IGNORECASE)
    segments: list[Segment] = []
    pos = 0
    for count, match in enumerate(pattern.finditer(text)):
        if count >= MAX_HITS:
            break
        if match.start() > pos:
            segments.append(Segment(text[pos : match.start()]))
        segments.append(Segment(match.group(0), hit=True))
        pos = match.end()
    if pos < len(text):
        segments.append(Segment(text[pos:]))
    return segments


def code_segments(text: str) -> list[Segment]:
    """Split prose on backticks: ``hit=True`` segments are inline code."""
    parts = text.split("`")
    if len(parts) % 2 == 0:  # unbalanced backtick: treat the last one literally
        parts[-2:] = [parts[-2] + "`" + parts[-1]]
    return [Segment(part, hit=bool(i % 2)) for i, part in enumerate(parts) if part]


def paragraphs(text: str | None) -> list[list[Segment]]:
    """Split prose into paragraphs (blank-line separated) of code segments."""
    clean = neutralize(text).strip()
    if not clean:
        return []
    blocks = [b.strip() for b in re.split(r"\n\s*\n", clean)]
    return [code_segments(b) for b in blocks if b]


def safe_url(value: str | None) -> str | None:
    """Return ``value`` if it is a plain http(s) URL safe to use as a link."""
    if not value or not isinstance(value, str):
        return None
    url = value.strip()
    if len(url) > 2048 or any(ch.isspace() or ord(ch) < 32 for ch in url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return None
    # Percent-encode characters that could end an autolink or attribute
    # (<, >, quotes, backtick, braces) and any non-ASCII; keep URI syntax.
    return quote(url, safe=";/?:@&=+$,-_.!~*()#[]%")
