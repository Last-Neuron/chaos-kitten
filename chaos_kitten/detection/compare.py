"""Response normalisation and comparison helpers shared by every check.

Active checks never judge a response in isolation: they compare it with a
benign baseline (and sometimes with a second baseline sample, or with the
response to a "false" twin payload). This module provides the primitives:

* :func:`reflection_variants` / :func:`strip_reflections` – remove every
  encoding of a payload from a response so that "the payload was echoed back"
  is never mistaken for "the server reacted to the payload";
* :func:`comparable` / :func:`similarity` – a JSON-aware, dynamic-value
  tolerant similarity in ``[0, 1]`` between two responses;
* :func:`name_tokens` – ``userId`` → ``["user", "id"]`` for field heuristics;
* :func:`trim_exchange` – keep evidence exchanges a sane size.

Everything here treats response content as hostile: inputs are capped before
any quadratic algorithm runs and nothing is ever evaluated.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any, Final
from urllib.parse import quote, quote_plus

from chaos_kitten.models.http import Exchange, ResponseRecord

#: Payloads shorter than this are never stripped from responses: removing
#: e.g. every ``'`` from a body would corrupt it more than it would help.
MIN_STRIP_LENGTH: Final = 4
#: Bodies are compared on at most this many tokens (SequenceMatcher is
#: quadratic in the worst case).
MAX_COMPARE_TOKENS: Final = 4000
#: Signature regexes run on at most this many characters of a body.
MAX_SCAN_CHARS: Final = 1_000_000
#: Evidence exchanges keep at most this many characters of a response body.
EVIDENCE_BODY_CHARS: Final = 64 * 1024

_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_ISO_TS = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_HTTP_DATE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\b"
)
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_EPOCH = re.compile(r"\b1[0-9]{9}(?:[0-9]{3})?(?:\.[0-9]+)?\b")
_TOKEN = re.compile(r"\w+|[^\w\s]")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_WS = re.compile(r"\s+")


# --------------------------------------------------------------------------- names


def name_tokens(name: str | None) -> list[str]:
    """Split ``userEmail`` / ``user_email`` / ``/user/email`` into lowercase tokens."""
    if not name:
        return []
    return [t.lower() for t in _SPLIT.split(_CAMEL.sub("_", name)) if t]


def normalize_name(name: str | None) -> str:
    """``userId`` / ``User-ID`` / ``user id`` → ``user_id`` (for glob matching)."""
    return "_".join(name_tokens(name))


def leaf_name(name: str) -> str:
    """Last segment of a JSON pointer / dotted path (``/user/email`` → ``email``)."""
    stripped = name.rstrip("/")
    for sep in ("/", "."):
        if sep in stripped:
            stripped = stripped.rsplit(sep, 1)[-1]
    return stripped.replace("~1", "/").replace("~0", "~")


# ---------------------------------------------------------------------- reflections


def payload_text(value: Any) -> str:
    """Text form of a payload as it would appear in a request."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return str(value)


def _json_unicode_escape(text: str) -> str:
    """``<`` → ``\\u003c`` style escaping used by "HTML-safe" JSON encoders."""
    out = []
    for ch in text:
        if ch in "<>&'\"" or ord(ch) < 0x20 or ord(ch) > 0x7E:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def reflection_variants(payload: str) -> list[str]:
    """Every common encoding under which ``payload`` may be echoed back.

    Raw, HTML-escaped (with and without quotes), URL-encoded (``%20`` and
    ``+``), JSON-string-escaped (``\\"``), ASCII-JSON / HTML-safe JSON
    (``\\u003c``) and upper-case ``\\u003C`` variants. Longest first, so that
    stripping never leaves a fragment of a longer variant behind.
    """
    if not payload:
        return []
    variants = {
        payload,
        html.escape(payload, quote=True),
        html.escape(payload, quote=False),
        html.escape(payload, quote=True).replace("&#x27;", "&#39;"),
        quote(payload, safe=""),
        quote_plus(payload, safe=""),
        quote(payload, safe="/:"),
        json.dumps(payload)[1:-1],
        json.dumps(payload, ensure_ascii=False)[1:-1],
    }
    esc = _json_unicode_escape(payload)
    variants.add(esc)
    variants.add(re.sub(r"\\u([0-9a-f]{4})", lambda m: "\\u" + m.group(1).upper(), esc))
    return sorted((v for v in variants if v), key=len, reverse=True)


def strip_reflections(text: str, payloads: Iterable[str]) -> str:
    """Remove every encoded reflection of each payload (≥ 4 chars) from ``text``."""
    out = text
    for payload in payloads:
        if len(payload) < MIN_STRIP_LENGTH:
            continue
        for variant in reflection_variants(payload):
            if variant in out:
                out = out.replace(variant, "")
    return out


def explained_by_payload(matched: str, payloads: Iterable[str])