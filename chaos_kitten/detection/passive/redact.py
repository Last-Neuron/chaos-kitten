"""Scrub sensitive values out of an exchange before it becomes evidence.

Evidence is copied into every report format (HTML, Markdown job summaries,
SARIF uploaded to code scanning, JSON, the scan store). When a detector reports
that a response *leaks* a value — a credential, a password hash, a card number
— the attached exchange must not republish that value in full. These helpers
return a deep copy of the exchange with every occurrence of the given values
replaced by their redacted form (request and response: URL, headers, body,
final URL and redirect chain). Only exact values are replaced, so the
surrounding evidence (field names, status, structure) stays intact.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from chaos_kitten.models.http import Exchange

#: Values shorter than this are not replaced (too likely to hit unrelated text).
MIN_REDACT_LENGTH = 4


def _needles(value: str) -> list[str]:
    """``value`` plus its JSON-escaped spelling (``a/b`` → ``a\\/b``-style forms)."""
    out = [value]
    escaped = json.dumps(value)[1:-1]
    if escaped != value:
        out.append(escaped)
    slash = escaped.replace("/", "\\/")
    if slash not in out:
        out.append(slash)
    return out


def _scrub(text: str, pairs: list[tuple[str, str]]) -> str:
    for needle, replacement in pairs:
        if needle in text:
            text = text.replace(needle, replacement)
    return text


def redact_exchange(exchange: Exchange, replacements: Mapping[str, str]) -> Exchange:
    """A copy of ``exchange`` with each key of ``replacements`` replaced by its value.

    Longer values are replaced first so a secret that contains another one is
    fully masked. Values shorter than :data:`MIN_REDACT_LENGTH` are ignored.
    """
    pairs: list[tuple[str, str]] = []
    for raw, masked in sorted(replacements.items(), key=lambda kv: -len(kv[0])):
        if len(raw) < MIN_REDACT_LENGTH or raw == masked:
            continue
        for needle in _needles(raw):
            pairs.append((needle, masked))
    if not pairs:
        return exchange
    copy = exchange.model_copy(deep=True)
    if copy.request is not None:
        req = copy.request
        req.url = _scrub(req.url, pairs)
        req.body = _scrub(req.body, pairs)
        req.headers = [(name, _scrub(value, pairs)) for name, value in req.headers]
    if copy.response is not None:
        resp = copy.response
        resp.body = _scrub(resp.body, pairs)
        resp.headers = [(name, _scrub(value, pairs)) for name, value in resp.headers]
        resp.final_url = _scrub(resp.final_url, pairs)
        resp.redirect_chain = [_scrub(url, pairs) for url in resp.redirect_chain]
    if copy.error:
        copy.error = _scrub(copy.error, pairs)
    return copy


__all__ = ["MIN_REDACT_LENGTH", "redact_exchange"]
