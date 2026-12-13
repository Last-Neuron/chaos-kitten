"""Terminal-safe text: target-controlled strings must not drive the terminal.

Finding titles, paths, parameters, payloads and spec titles can contain
anything the API (or its spec) sends. Rich strips only a few control codes,
so an ``ESC`` sequence in a response could recolour, move the cursor, clear
the screen or set the window title. :func:`clean` makes every control,
bidirectional-override and zero-width character visible instead.
"""

from __future__ import annotations

import re

# C0/C1 controls except TAB and LF.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Bidi overrides/isolates and zero-width characters (visual spoofing).
_INVISIBLE_RE = re.compile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def _visible(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


def clean(text: object, limit: int | None = None, *, single_line: bool = False) -> str:
    """Return ``text`` with control and invisible characters made visible.

    Args:
        text: any value (``None`` becomes ``""``).
        limit: truncate to this many characters (with an ellipsis).
        single_line: also turn newlines and tabs into visible escapes.
    """
    if text is None:
        return ""
    out = str(text)
    if single_line:
        out = out.replace("\r\n", "\n").replace("\n", "\\n").replace("\t", " ")
    out = _CONTROL_RE.sub(_visible, out)
    out = _INVISIBLE_RE.sub(_visible, out)
    out = _SURROGATE_RE.sub(_visible, out)
    if limit is not None and len(out) > limit:
        out = out[: max(0, limit - 1)] + "\u2026"
    return out


__all__ = ["clean"]
