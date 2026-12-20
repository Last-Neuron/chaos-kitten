"""Finding deduplication and merging.

Checks report the same issue many times: passive checks see every response,
host-wide checks run on several endpoints, and a finding may be confirmed by
more than one payload. :class:`FindingSet` keeps exactly one finding per
:attr:`Finding.id` (the fingerprint over rule, method, path, location and
parameter) and merges duplicates into it:

* the most severe, then most confident, report becomes the primary one (its
  title, description and payload are kept);
* severity and confidence are the highest seen;
* evidence exchanges are merged (primary first, no repeats) and capped at
  :data:`MAX_EXCHANGES_PER_FINDING`; matched indicators and tags are unioned.

Stored findings are always JSON-serializable: lone UTF-16 surrogates (from
hostile responses or fuzz payloads) are replaced by visible ``\\uXXXX`` escapes
(:func:`~chaos_kitten.models.common.json_safe`), so one odd string can never
stop the scan result, the reports or the dashboard from being written.

Stored response bodies are bounded (:func:`bound_body`): checks see the whole
response (up to ``executor.max_response_bytes``), but an evidence exchange
keeps at most :data:`MAX_STORED_BODY_CHARS` characters of it — the head plus
windows around the payload and the matched indicators, with a visible
``… [N characters not stored] …`` marker at each cut and ``body_truncated``
set (``body_size`` still gives the full size). A target answering every probe
with megabytes cannot inflate the scan result, the reports or the dashboard.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from typing import Final

from chaos_kitten.models.common import Confidence, Severity, json_safe
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange

#: Evidence exchanges kept per finding (keeps reports and scan.json small).
MAX_EXCHANGES_PER_FINDING: Final = 3
#: Matched indicators kept per finding.
MAX_MATCHED_PER_FINDING: Final = 20


#: Most characters of a response body stored per evidence exchange.
MAX_STORED_BODY_CHARS: Final = 256 * 1024
#: Characters kept around the first occurrence of each focus string.
STORED_BODY_WINDOW: Final = 8 * 1024
#: Focus windows kept per body (the rest of the budget is the head).
MAX_STORED_WINDOWS: Final = 8
#: Focus strings shorter than this are ignored (they match everywhere).
_MIN_FOCUS: Final = 3
#: Longest focus string searched for.
_MAX_FOCUS: Final = 300
#: Room reserved for each cut marker.
_MARKER_ROOM: Final = 64


def _gap(count: int) -> str:
    return f"\n… [{count:,} characters not stored] …\n"


def _focus_spans(body: str, focus: Iterable[str]) -> list[tuple[int, int]]:
    """``(start, end)`` of the first occurrence of each usable focus string."""
    spans: list[tuple[int, int]] = []
    seen: set[str] = set()
    for needle in focus:
        if not isinstance(needle, str):
            continue
        needle = needle[:_MAX_FOCUS]
        key = needle.lower()
        if len(needle.strip()) < _MIN_FOCUS or key in seen:
            continue
        seen.add(key)
        match = re.search(re.escape(needle), body, re.IGNORECASE)
        if match is not None:
            spans.append(match.span())
    return sorted(spans)[:MAX_STORED_WINDOWS]


def bound_body(
    body: str, focus: Sequence[str] = (), *, limit: int = MAX_STORED_BODY_CHARS
) -> str:
    """``body`` cut to about ``limit`` characters, keeping what matters.

    Keeps windows of :data:`STORED_BODY_WINDOW` characters around the first
    occurrence of each ``focus`` string (the payload, matched indicators) and
    fills the rest of the budget with the head of the body. Each cut is
    replaced by a ``… [N characters not stored] …`` line. A body within
    ``limit`` is returned unchanged (so bounding is idempotent).
    """
    if len(body) <= limit:
        return body
    half = STORED_BODY_WINDOW // 2
    windows = [
        (max(0, start - half), min(len(body), end + half))
        for start, end in _focus_spans(body, focus)
    ]
    reserved = sum(end - start for start, end in windows)
    head = max(0, limit - reserved - _MARKER_ROOM * (len(windows) + 1))
    spans = sorted([(0, head), *windows])
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        elif end > start:
            merged.append((start, end))
    parts: list[str] = []
    position = 0
    for start, end in merged:
        if start > position:
            parts.append(_gap(start - position))
        parts.append(body[start:end])
        position = end
    if position < len(body):
        parts.append(_gap(len(body) - position))
    return "".join(parts)


def _bound_exchange(exchange: Exchange, focus: Sequence[str]) -> Exchange:
    response = exchange.response
    if response is None or len(response.body) <= MAX_STORED_BODY_CHARS:
        return exchange
    bounded = response.model_copy(
        update={
            "body": bound_body(response.body, focus),
            "body_truncated": True,
            "body_size": max(
                response.body_size, len(response.body.encode("utf-8", "replace"))
            ),
        }
    )
    return exchange.model_copy(update={"response": bounded})


def bound_evidence(finding: Finding) -> Finding:
    """Copy of ``finding`` whose evidence bodies are bounded (:func:`bound_body`)."""
    evidence = finding.evidence
    exchanges = [*evidence.exchanges, evidence.baseline]
    if not any(
        e is not None
        and e.response is not None
        and len(e.response.body) > MAX_STORED_BODY_CHARS
        for e in exchanges
    ):
        return finding
    focus = [*evidence.matched, *([finding.payload] if finding.payload else [])]
    bounded = evidence.model_copy(
        update={
            "exchanges": [_bound_exchange(e, focus) for e in evidence.exchanges],
            "baseline": _bound_exchange(evidence.baseline, focus)
            if evidence.baseline is not None
            else None,
        }
    )
    return finding.model_copy(update={"evidence": bounded})


def _rank(finding: Finding) -> tuple[int, int]:
    return (finding.severity.rank, finding.confidence.rank)


def _union(first: Iterable[str], second: Iterable[str], cap: int) -> list[str]:
    seen: dict[str, None] = {}
    for item in (*first, *second):
        if item not in seen:
            seen[item] = None
            if len(seen) >= cap:
                break
    return list(seen)


def cap_evidence(finding: Finding) -> Finding:
    """Copy of ``finding`` with at most :data:`MAX_EXCHANGES_PER_FINDING` exchanges."""
    exchanges = finding.evidence.exchanges
    matched = finding.evidence.matched
    if (
        len(exchanges) <= MAX_EXCHANGES_PER_FINDING
        and len(matched) <= MAX_MATCHED_PER_FINDING
    ):
        return finding
    evidence = finding.evidence.model_copy(
        update={
            "exchanges": list(exchanges[:MAX_EXCHANGES_PER_FINDING]),
            "matched": list(matched[:MAX_MATCHED_PER_FINDING]),
        }
    )
    return finding.model_copy(update={"evidence": evidence})


def merge_findings(existing: Finding, new: Finding) -> Finding:
    """Merge two findings with the same id (see the module docstring)."""
    primary, secondary = (
        (new, existing) if _rank(new) > _rank(existing) else (existing, new)
    )
    exchanges = list(primary.evidence.exchanges)
    known = {e.id for e in exchanges}
    for exchange in secondary.evidence.exchanges:
        if len(exchanges) >= MAX_EXCHANGES_PER_FINDING:
            break
        if exchange.id not in known:
            exchanges.append(exchange)
            known.add(exchange.id)
    evidence = Evidence(
        summary=primary.evidence.summary,
        matched=_union(
            primary.evidence.matched,
            secondary.evidence.matched,
            MAX_MATCHED_PER_FINDING,
        ),
        exchanges=exchanges[:MAX_EXCHANGES_PER_FINDING],
        baseline=primary.evidence.baseline or secondary.evidence.baseline,
    )
    severity: Severity = max(primary.severity, secondary.severity, key=lambda s: s.rank)
    confidence: Confidence = max(
        primary.confidence, secondary.confidence, key=lambda c: c.rank
    )
    return primary.model_copy(
        update={
            "severity": severity,
            "confidence": confidence,
            "evidence": evidence,
            "tags": _union(primary.tags, secondary.tags, 50),
            "cwe": _union(primary.cwe, secondary.cwe, 20),
            "owasp": _union(primary.owasp, secondary.owasp, 20),
            "references": _union(primary.references, secondary.references, 30),
            "detected_at": min(primary.detected_at, secondary.detected_at),
        }
    )


class FindingSet:
    """Findings keyed by id, merged on insert, in first-seen order."""

    def __init__(self) -> None:
        self._items: dict[str, Finding] = {}

    def add(self, finding: Finding) -> tuple[Finding, bool]:
        """Insert or merge ``finding``; returns ``(stored finding, is_new)``."""
        finding = bound_evidence(json_safe(finding))
        current = self._items.get(finding.id)
        if current is None:
            stored = cap_evidence(finding)
            self._items[finding.id] = stored
            return stored, True
        merged = merge_findings(current, finding)
        self._items[finding.id] = merged
        return merged, False

    def replace(self, finding: Finding) -> Finding:
        """Overwrite the stored finding with the same id (e.g. after LLM triage).

        Returns ``finding`` as it is stored (JSON-safe, bodies bounded), also
        when no finding has that id (then nothing is stored).
        """
        stored = bound_evidence(json_safe(finding))
        if finding.id in self._items:
            self._items[finding.id] = stored
        return stored

    def get(self, finding_id: str) -> Finding | None:
        return self._items.get(finding_id)

    def __contains__(self, finding_id: object) -> bool:
        return finding_id in self._items

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[Finding]:
        return iter(list(self._items.values()))

    def values(self) -> list[Finding]:
        return list(self._items.values())


__all__ = [
    "MAX_EXCHANGES_PER_FINDING",
    "MAX_STORED_BODY_CHARS",
    "FindingSet",
    "bound_body",
    "bound_evidence",
    "cap_evidence",
    "merge_findings",
]
