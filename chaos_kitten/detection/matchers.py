"""Evaluation of declarative profile matchers for the ``generic`` check.

A profile that does not map to a hardened built-in oracle uses the ``generic``
check, driven by a list of :class:`~chaos_kitten.models.profile.Matcher`
entries combined with AND/OR. The central false-positive defence is
``baseline_absent`` (default true): a ``word``/``regex`` match counts only when
it is **not** also present in the benign baseline response, so content that is
always there (a docs page that mentions ``SQL``, a stable error string) never
fires.

:func:`evaluate` returns a :class:`MatchResult` with whether the matchers fired,
the human-readable reasons, and whether *only* status matchers contributed
(used by the generic check to cap a status-only match at ``info`` severity — a
status code alone is never a strong signal).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Final

from chaos_kitten.detection.base import effective_text
from chaos_kitten.models.http import Exchange, ResponseRecord
from chaos_kitten.models.profile import Matcher

_MAX_REASONS: Final = 8


@dataclass
class MatchResult:
    """Outcome of evaluating a profile's matchers against an exchange."""

    matched: bool
    reasons: list[str] = field(default_factory=list)
    #: Whether the only matchers that contributed were ``status`` matchers.
    status_only: bool = True

    def __bool__(self) -> bool:
        return self.matched


def _part_text(
    response: ResponseRecord | None, part: str, body: str | None = None
) -> str:
    """Headers, body or both; ``body`` overrides the raw body (MCP tool output)."""
    if response is None:
        return ""
    if part == "headers":
        return "\n".join(f"{k}: {v}" for k, v in response.headers)
    body = (response.body or "") if body is None else body
    if part == "all":
        headers = "\n".join(f"{k}: {v}" for k, v in response.headers)
        return headers + "\n" + body
    return body


def _match_words(matcher: Matcher, text: str) -> tuple[bool, list[str]]:
    flags = re.IGNORECASE if matcher.case_insensitive else 0
    hits: list[str] = []
    for value in matcher.values:
        needle = str(value)
        haystack = text
        if matcher.case_insensitive:
            needle, haystack = needle.lower(), haystack.lower()
        if needle in haystack:
            hits.append(str(value))
            if matcher.condition == "or":
                break
        elif matcher.condition == "and":
            return False, []
    _ = flags
    if matcher.condition == "and":
        return (len(hits) == len(matcher.values)), hits
    return (bool(hits)), hits


def _match_regex(matcher: Matcher, text: str) -> tuple[bool, list[str]]:
    flags = re.IGNORECASE if matcher.case_insensitive else 0
    hits: list[str] = []
    for value in matcher.values:
        pattern = re.compile(str(value), flags)
        found = pattern.search(text)
        if found is not None:
            hits.append(found.group(0)[:120])
            if matcher.condition == "or":
                break
        elif matcher.condition == "and":
            return False, []
    if matcher.condition == "and":
        return (len(hits) == len(matcher.values)), hits
    return (bool(hits)), hits


def _match_status(
    matcher: Matcher, response: ResponseRecord | None
) -> tuple[bool, list[str]]:
    if response is None:
        return False, []
    wanted = {int(v) for v in matcher.values}
    if response.status in wanted:
        return True, [f"status {response.status}"]
    return False, []


def _match_header(
    matcher: Matcher, response: ResponseRecord | None
) -> tuple[bool, list[str]]:
    if response is None or not matcher.name:
        return False, []
    values = response.header_all(matcher.name)
    if not values:
        return False, []
    if not matcher.values:
        return True, [f"{matcher.name} present"]
    flags = re.IGNORECASE if matcher.case_insensitive else 0
    for want in matcher.values:
        pattern = re.compile(str(want), flags)
        for v in values:
            if pattern.search(v):
                return True, [f"{matcher.name}: {v[:80]}"]
    return False, []


def _raw_match(matcher: Matcher, exchange: Exchange) -> tuple[bool, list[str]]:
    """Evaluate a single matcher against an exchange (no baseline, no negation)."""
    response = exchange.response
    if matcher.type == "status":
        return _match_status(matcher, response)
    if matcher.type == "header":
        return _match_header(matcher, response)
    # MCP tool calls: match the decoded tool output, not its JSON-RPC wrapping.
    body = effective_text(exchange)
    text = _part_text(response, matcher.part, body)
    if matcher.type == "word":
        return _match_words(matcher, text)
    if matcher.type == "regex":
        return _match_regex(matcher, text)
    if matcher.type == "reflection":
        payload = exchange.spec.tags.get("payload", "")
        if payload and payload in body:
            return True, [f"reflected {payload[:60]!r}"]
        return False, []
    if matcher.type == "time":
        threshold = matcher.threshold_ms or 0
        elapsed = response.elapsed_ms if response else 0.0
        if elapsed >= threshold:
            return True, [f"{elapsed:.0f}ms >= {threshold}ms"]
        return False, []
    if matcher.type == "length_diff":
        return False, []  # handled with the baseline in evaluate
    return False, []


def _one_matcher(
    matcher: Matcher, attack: Exchange, baseline: Exchange | None
) -> tuple[bool, list[str]]:
    """Evaluate one matcher, applying ``negative`` and ``baseline_absent``."""
    if matcher.type == "length_diff":
        return _length_diff(matcher, attack, baseline)
    if matcher.type == "time":
        return _time_matcher(matcher, attack, baseline)

    hit, reasons = _raw_match(matcher, attack)

    if matcher.negative:
        return (not hit), ([] if hit else [f"absent: {matcher.type}"])

    if (
        matcher.baseline_absent
        and matcher.type in ("word", "regex", "header", "reflection")
        and baseline is not None
    ):
        base_hit, _ = _raw_match(matcher, baseline)
        if base_hit:
            return False, []

    return hit, reasons


def _length_diff(
    matcher: Matcher, attack: Exchange, baseline: Exchange | None
) -> tuple[bool, list[str]]:
    if baseline is None or baseline.response is None or attack.response is None:
        return False, []
    ratio = matcher.ratio or 0.2
    base_len = max(len(baseline.response.body or ""), 1)
    attack_len = len(attack.response.body or "")
    diff = abs(attack_len - base_len) / base_len
    if diff >= ratio:
        return True, [f"length changed {diff * 100:.0f}% vs baseline"]
    return False, []


def _time_matcher(
    matcher: Matcher, attack: Exchange, baseline: Exchange | None
) -> tuple[bool, list[str]]:
    threshold = matcher.threshold_ms or 0
    elapsed = attack.response.elapsed_ms if attack.response else 0.0
    if baseline is not None and baseline.response is not None:
        base = baseline.response.elapsed_ms
        if elapsed - base >= threshold:
            return True, [f"{elapsed - base:.0f}ms slower than baseline"]
        return False, []
    if elapsed >= threshold:
        return True, [f"{elapsed:.0f}ms response time"]
    return False, []


def evaluate(
    matchers: list[Matcher],
    condition: str,
    attack: Exchange,
    baseline: Exchange | None = None,
) -> MatchResult:
    """Evaluate ``matchers`` (combined by ``condition``) against ``attack``.

    ``baseline`` enables ``baseline_absent`` (default per-matcher) and the
    differential matchers (``time``, ``length_diff``). With ``condition='and'``
    every matcher must fire; with ``'or'`` any one suffices.
    """
    if not matchers:
        return MatchResult(matched=False)
    results: list[tuple[bool, list[str]]] = [
        _one_matcher(m, attack, baseline) for m in matchers
    ]
    fired = [
        (m, hit, reasons) for m, (hit, reasons) in zip(matchers, results, strict=True)
    ]

    if condition == "and":
        matched = all(hit for _m, hit, _r in fired)
    else:
        matched = any(hit for _m, hit, _r in fired)

    reasons: list[str] = []
    status_only = True
    for m, hit, rs in fired:
        if not hit:
            continue
        reasons.extend(rs)
        if m.type != "status":
            status_only = False
    return MatchResult(
        matched=matched, reasons=reasons[:_MAX_REASONS], status_only=status_only
    )


__all__ = ["MatchResult", "evaluate"]
