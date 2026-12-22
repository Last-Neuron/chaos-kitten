"""Compare two scans of the same API: what is new, what is gone, what remains."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanResult, ScanStatus


@dataclass
class Comparison:
    """Findings of two scans, matched by their stable id."""

    new: list[Finding] = field(default_factory=list)
    worse: list[tuple[Finding, Finding]] = field(default_factory=list)
    """``(old, new)`` of findings that got more severe."""
    fixed: list[Finding] = field(default_factory=list)
    not_tested: list[tuple[Finding, str]] = field(default_factory=list)
    """Findings the new scan could not have seen, and why."""
    unchanged: list[Finding] = field(default_factory=list)

    def exceeds(self, threshold: Severity | None) -> bool:
        """A new or worse finding at or above ``threshold`` (accepted ones aside)."""
        if threshold is None:
            return False
        return any(
            f.severity.rank >= threshold.rank and f.accepted is None
            for f in [*self.new, *(after for _, after in self.worse)]
        )

    def to_json(self) -> dict[str, Any]:
        def row(finding: Finding, **more: Any) -> dict[str, Any]:
            return {
                "id": finding.id,
                "rule_id": finding.rule_id,
                "title": finding.title,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "endpoint": finding.endpoint,
                "parameter": finding.parameter,
                "accepted": finding.accepted is not None,
                **more,
            }

        return {
            "summary": {
                "new": len(self.new),
                "worse": len(self.worse),
                "fixed": len(self.fixed),
                "not_tested": len(self.not_tested),
                "unchanged": len(self.unchanged),
            },
            "new": [row(f) for f in self.new],
            "worse": [row(b, was=a.severity.value) for a, b in self.worse],
            "fixed": [row(f) for f in self.fixed],
            "not_tested": [row(f, why=why) for f, why in self.not_tested],
            "unchanged": [row(f) for f in self.unchanged],
        }


def _why_not_tested(finding: Finding, old: ScanResult, new: ScanResult) -> str | None:
    """Why ``new`` says nothing about ``finding`` (``None``: it was tested)."""
    if new.status is not ScanStatus.COMPLETED:
        return f"the new scan is {new.status.value}"
    if finding.profile_id and new.profiles and finding.profile_id not in new.profiles:
        return f"profile {finding.profile_id} did not run"
    key = finding.endpoint
    if key is not None and any(c.key == key for c in old.coverage):
        row = next((c for c in new.coverage if c.key == key), None)
        if row is None:
            return "the endpoint was not in the new scan"
        if row.skipped_reason:
            return f"the endpoint was skipped: {row.skipped_reason}"
        check = finding.rule_id.partition(".")[0]
        for where, item in new.untested():
            if where == key and item.check == check:
                return f"the new scan got no answer: {item.reason}"
    return None


def compare_scans(old: ScanResult, new: ScanResult) -> Comparison:
    """Match the findings of two scans.

    A finding that is gone counts as fixed only when the new scan completed
    and still tested its endpoint with its profile.
    """
    out = Comparison()
    before = {f.id: f for f in old.findings}
    after = {f.id for f in new.findings}
    for finding in new.findings:
        previous = before.get(finding.id)
        if previous is None:
            out.new.append(finding)
        elif finding.severity.rank > previous.severity.rank:
            out.worse.append((previous, finding))
        else:
            out.unchanged.append(finding)
    for finding in old.findings:
        if finding.id not in after:
            why = _why_not_tested(finding, old, new)
            if why is None:
                out.fixed.append(finding)
            else:
                out.not_tested.append((finding, why))
    return out


__all__ = ["Comparison", "compare_scans"]
