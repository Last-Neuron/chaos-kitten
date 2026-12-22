"""Format-independent report preparation: ordering, filtering, risk scoring.

Every renderer works on the output of :func:`prepare_result`, so options such
as ``include_poc`` / ``include_exchanges`` / ``min_confidence`` behave the
same way in HTML, Markdown, SARIF, JUnit and JSON.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.scan import ScanResult, ScanStats
from chaos_kitten.reporting.poc import finding_poc
from chaos_kitten.reporting.taxonomy import category_label

__all__ = [
    "CONFIDENCE_ORDER",
    "SEVERITY_ORDER",
    "RiskScore",
    "duration_seconds",
    "filter_findings",
    "prepare_result",
    "risk_score",
    "sort_findings",
]

#: Most severe first.
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)
#: Most confident first.
CONFIDENCE_ORDER: tuple[Confidence, ...] = (
    Confidence.CERTAIN,
    Confidence.FIRM,
    Confidence.TENTATIVE,
)

# Risk model: the worst finding sets the floor, volume adds up to 30 points.
_SEVERITY_BASE = {
    Severity.CRITICAL: 70.0,
    Severity.HIGH: 50.0,
    Severity.MEDIUM: 30.0,
    Severity.LOW: 12.0,
    Severity.INFO: 2.0,
}
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 6.0,
    Severity.MEDIUM: 3.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.2,
}
_CONFIDENCE_FACTOR = {
    Confidence.CERTAIN: 1.0,
    Confidence.FIRM: 0.9,
    Confidence.TENTATIVE: 0.6,
}
_VOLUME_POINTS = 30.0
_VOLUME_SCALE = 30.0


@dataclass(frozen=True)
class RiskScore:
    """A 0-100 headline risk number with a severity-style band."""

    score: int
    level: str  # "none" | "low" | "medium" | "high" | "critical"

    @property
    def label(self) -> str:
        return {
            "none": "No known risk",
            "low": "Low risk",
            "medium": "Moderate risk",
            "high": "High risk",
            "critical": "Critical risk",
        }[self.level]


def risk_score(findings: Iterable[Finding]) -> RiskScore:
    """Compute the headline risk score.

    The most severe finding (weighted by confidence) sets a base of up to 70
    points; the total weighted volume adds up to 30 more with diminishing
    returns, so ten low findings never outrank one certain critical.
    """
    base = 0.0
    volume = 0.0
    for f in findings:
        factor = _CONFIDENCE_FACTOR.get(f.confidence, 0.6)
        base = max(base, _SEVERITY_BASE[f.severity] * factor)
        volume += _SEVERITY_WEIGHT[f.severity] * factor
    if base == 0.0 and volume == 0.0:
        return RiskScore(0, "none")
    score = round(base + _VOLUME_POINTS * (1.0 - math.exp(-volume / _VOLUME_SCALE)))
    score = max(1, min(100, score))
    if score >= 75:
        level = "critical"
    elif score >= 50:
        level = "high"
    elif score >= 25:
        level = "medium"
    else:
        level = "low"
    return RiskScore(score, level)


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Most severe and most confident first, then stable by rule and endpoint.

    Accepted findings come last.
    """
    return sorted(
        findings,
        key=lambda f: (
            f.accepted is not None,
            -f.severity.rank,
            -f.confidence.rank,
            f.rule_id,
            f.path or "",
            (f.method or "").upper(),
            f.parameter or "",
        ),
    )


def filter_findings(
    findings: Iterable[Finding], min_confidence: Confidence | str | None
) -> list[Finding]:
    """Drop findings below ``min_confidence`` (``None`` keeps everything)."""
    items = list(findings)
    if min_confidence is None:
        return items
    threshold = Confidence(min_confidence)
    return [f for f in items if f.confidence.rank >= threshold.rank]


def duration_seconds(result: ScanResult) -> float:
    """Scan duration: recorded stats, else wall-clock between start and finish."""
    if result.stats.duration_s:
        return float(result.stats.duration_s)
    if result.finished_at is not None and isinstance(result.started_at, datetime):
        return max(0.0, (result.finished_at - result.started_at).total_seconds())
    return 0.0


def _prepare_finding(
    finding: Finding, *, include_poc: bool, include_exchanges: bool, base_url: str
) -> Finding:
    poc: str | None = None
    if include_poc:
        try:
            poc = finding_poc(finding, base_url=base_url) or finding.poc
        except Exception:  # noqa: BLE001 - a broken record must not kill a report
            poc = finding.poc
    update: dict[str, object] = {"poc": poc}
    if not include_exchanges:
        update["evidence"] = Evidence(
            summary=finding.evidence.summary, matched=list(finding.evidence.matched)
        )
    return finding.model_copy(update=update)


def prepare_result(
    result: ScanResult,
    *,
    include_poc: bool = True,
    include_exchanges: bool = True,
    min_confidence: Confidence | str | None = None,
) -> ScanResult:
    """Return a report-ready copy of ``result`` (the input is not modified).

    * findings are filtered by ``min_confidence`` and sorted most severe first;
    * ``poc`` is filled from the evidence when ``include_poc`` (else cleared);
    * evidence exchanges are dropped unless ``include_exchanges``;
    * ``stats.findings`` / ``stats.by_severity`` are made consistent with the
      findings that remain;
    * credentials in URLs (``target``, ``spec_source``, messages) are masked
      (``https://user:***@host``).
    """
    result = result.with_masked_urls()
    kept = sort_findings(filter_findings(result.findings, min_confidence))
    findings = [
        _prepare_finding(
            f,
            include_poc=include_poc,
            include_exchanges=include_exchanges,
            base_url=result.target,
        )
        for f in kept
    ]
    counts = Counter(f.severity.value for f in findings)
    stats: ScanStats = result.stats.model_copy(
        update={
            "findings": len(findings),
            "by_severity": {s.value: counts.get(s.value, 0) for s in Severity},
        }
    )
    return result.model_copy(update={"findings": findings, "stats": stats})


def category_counts(findings: Sequence[Finding]) -> list[tuple[str, int]]:
    """Category display labels by number of findings (descending), then name."""
    counts = Counter(category_label(f.category) for f in findings)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
