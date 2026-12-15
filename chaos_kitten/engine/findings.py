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
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Final

from chaos_kitten.models.common import Confidence, Severity, json_safe
from chaos_kitten.models.finding import Evidence, Finding

#: Evidence exchanges kept per finding (keeps reports and scan.json small).
MAX_EXCHANGES_PER_FINDING: Final = 3
#: Matched indicators kept per finding.
MAX_MATCHED_PER_FINDING: Final = 20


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
        finding = json_safe(finding)
        current = self._items.get(finding.id)
        if current is None:
            stored = cap_evidence(finding)
            self._items[finding.id] = stored
            return stored, True
        merged = merge_findings(current, finding)
        self._items[finding.id] = merged
        return merged, False

    def replace(self, finding: Finding) -> None:
        """Overwrite the stored finding with the same id (e.g. after LLM triage)."""
        if finding.id in self._items:
            self._items[finding.id] = json_safe(finding)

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
    "FindingSet",
    "cap_evidence",
    "merge_findings",
]
