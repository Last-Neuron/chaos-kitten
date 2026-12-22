"""Compact, agent-safe JSON views of scans, findings, profiles and spec diffs.

Every view splits its fields in two:

* values Chaos Kitten itself produced from a closed vocabulary or from the
  person running it (ids, severities, confidence, rule ids, CWE/OWASP ids,
  counts, timestamps, the target URL that was asked for, and remediation text
  and references *identical* to those of a loaded attack profile) are returned
  as-is, cleaned and capped;
* anything the scanned application or its API description controls (API
  title, endpoint paths, parameters, finding titles and descriptions that
  quote them, evidence, response bodies and headers, curl commands, error
  and warning messages, and any remediation text or reference a check wrote
  itself) goes under ``untrusted_target_data``, stripped of
  control/invisible characters and capped (see :mod:`.sanitize`).

The remediation rule fails closed: a check could build its advice from what
the target returned, so only text that matches a profile verbatim is shown
outside ``untrusted_target_data``.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Final

from chaos_kitten.http.redaction import is_sensitive_header
from chaos_kitten.mcp_server.sanitize import (
    POC_LIMIT,
    SHORT_LIMIT,
    TEXT_LIMIT,
    UNTRUSTED_KEY,
    URL_LIMIT,
    clean_headers,
    clean_list,
    clean_optional,
    clean_text,
    excerpt,
)
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.scan import EndpointCoverage, ScanResult, ScanStats

if TYPE_CHECKING:
    from chaos_kitten.engine.store import ScanSummary
    from chaos_kitten.ingest import SurfaceDiff
    from chaos_kitten.models.profile import AttackProfile

#: Exchanges shown per finding (attack exchanges; the baseline is extra).
MAX_EXCHANGES: Final = 2
#: Items in long lists (errors, warnings, skipped endpoints, diff changes).
MAX_LIST_ITEMS: Final = 20
MAX_DIFF_CHANGES: Final = 100
#: Tag the optional LLM triage adds when it rewrote a finding's text.
_AI_EDITED_TAG: Final = "ai-edited"
_ID_LIMIT: Final = 128


@dataclass(frozen=True)
class TrustedText:
    """Remediation texts and references written by attack profiles (not by the target).

    Only text found here verbatim is returned outside ``untrusted_target_data``.
    """

    remediation: frozenset[str] = frozenset()
    references: frozenset[str] = frozenset()

    @classmethod
    def from_profiles(cls, profiles: Iterable[AttackProfile]) -> TrustedText:
        """The remediation texts and references of ``profiles``."""
        remediation: set[str] = set()
        references: set[str] = set()
        for profile in profiles:
            if profile.remediation:
                remediation.add(profile.remediation)
            references.update(r for r in profile.references if r)
        return cls(frozenset(remediation), frozenset(references))


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def severity_counts(findings: Iterable[Finding]) -> dict[str, int]:
    """Findings per severity (every severity present, most severe first)."""
    counts = {s.value: 0 for s in sorted(Severity, key=lambda s: -s.rank)}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def stats_view(stats: ScanStats) -> dict[str, Any]:
    """The numeric scan statistics."""
    return {
        "endpoints": stats.endpoints,
        "attack_cases": stats.attack_cases,
        "requests_sent": stats.requests_sent,
        "requests_blocked": stats.requests_blocked,
        "requests_failed": stats.requests_failed,
        "findings": stats.findings,
        "duration_s": round(stats.duration_s, 3),
    }


# -------------------------------------------------------------------- findings


def finding_row(finding: Finding) -> dict[str, Any]:
    """One line of a findings list."""
    return {
        "id": clean_text(finding.id, _ID_LIMIT),
        "rule_id": clean_text(finding.rule_id, _ID_LIMIT),
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "category": clean_text(finding.category, 64),
        "cwe": clean_list(finding.cwe, limit=32, max_items=5),
        "owasp": clean_list(finding.owasp, limit=32, max_items=5),
        UNTRUSTED_KEY: {
            "title": clean_text(finding.title, SHORT_LIMIT),
            "endpoint": clean_optional(finding.endpoint, URL_LIMIT),
            "parameter": clean_optional(finding.parameter, SHORT_LIMIT),
        },
    }


def _exchange_view(exchange: Exchange, *, keep: Sequence[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    request = exchange.request
    if request is not None:
        masked = [name for name, _ in request.headers if is_sensitive_header(name)]
        out["request"] = {
            "method": clean_text(request.method, 16),
            "url": clean_text(request.url, URL_LIMIT),
            "headers": clean_headers(request.headers, mask=masked, keep=keep),
            "body": excerpt(request.body),
        }
    else:
        out["request"] = {
            "method": clean_text(exchange.spec.method, 16),
            "path": clean_text(exchange.spec.path, URL_LIMIT),
        }
    response = exchange.response
    if response is not None:
        masked = [name for name, _ in response.headers if is_sensitive_header(name)]
        out["response"] = {
            "status": response.status,
            "headers": clean_headers(response.headers, mask=masked),
            "body": excerpt(response.body),
            "elapsed_ms": round(response.elapsed_ms, 1),
        }
    if exchange.error:
        out["error"] = clean_text(exchange.error, TEXT_LIMIT)
    return out


def _poc(finding: Finding, base_url: str | None) -> str | None:
    poc = finding.poc
    if not poc:
        try:
            from chaos_kitten.reporting.poc import finding_poc

            poc = finding_poc(finding, base_url=base_url)
        except Exception:  # a PoC is a convenience; never fail the tool on it
            poc = None
    return poc


def finding_detail(
    finding: Finding,
    *,
    base_url: str | None = None,
    trusted: TrustedText | None = None,
) -> dict[str, Any]:
    """Everything about one finding: evidence excerpts, remediation, curl PoC.

    Args:
        finding: the finding.
        base_url: the scan's target (for the curl PoC when the finding has none).
        trusted: profile-written remediation texts and references; anything
            else (or text the optional LLM triage rewrote) is returned under
            ``untrusted_target_data``.
    """
    trusted = trusted if trusted is not None else TrustedText()
    out = finding_row(finding)
    ai_edited = _AI_EDITED_TAG in finding.tags
    own_references = [r for r in finding.references if r in trusted.references]
    other_references = [r for r in finding.references if r not in trusted.references]
    remediation_trusted = not ai_edited and (
        not finding.remediation or finding.remediation in trusted.remediation
    )
    out.update(
        {
            "profile_id": clean_optional(finding.profile_id, _ID_LIMIT),
            "location": finding.location.value if finding.location else None,
            "detected_at": _iso(finding.detected_at),
            "references": clean_list(own_references, limit=URL_LIMIT, max_items=10),
        }
    )
    if remediation_trusted:
        out["remediation"] = clean_text(finding.remediation, 4000, single_line=False)
    keep = [finding.payload] if finding.payload else []
    evidence = finding.evidence
    untrusted: dict[str, Any] = out[UNTRUSTED_KEY]
    untrusted.update(
        {
            "description": clean_text(
                finding.description, TEXT_LIMIT * 2, single_line=False
            ),
            "payload": clean_optional(finding.payload, URL_LIMIT),
            "evidence": {
                "summary": clean_text(evidence.summary, TEXT_LIMIT),
                "matched": clean_list(
                    evidence.matched, limit=SHORT_LIMIT, max_items=10
                ),
                "exchanges": [
                    _exchange_view(e, keep=keep)
                    for e in evidence.exchanges[:MAX_EXCHANGES]
                ],
                "exchanges_total": len(evidence.exchanges),
                "baseline": _exchange_view(evidence.baseline, keep=keep)
                if evidence.baseline is not None
                else None,
            },
        }
    )
    poc = _poc(finding, base_url)
    if poc:
        untrusted["curl_poc"] = excerpt(poc, POC_LIMIT)
    if not remediation_trusted:
        untrusted["remediation"] = clean_text(
            finding.remediation, 4000, single_line=False
        )
    if other_references:
        untrusted["references"] = clean_list(
            other_references, limit=URL_LIMIT, max_items=10
        )
    return out


# ------------------------------------------------------------------------ scans


def _skipped(coverage: Sequence[EndpointCoverage]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for record in coverage:
        if record.skipped_reason and len(out) < MAX_LIST_ITEMS:
            out.append(
                {
                    "endpoint": clean_text(record.key, URL_LIMIT),
                    "reason": clean_text(record.skipped_reason, SHORT_LIMIT),
                }
            )
    return out


def _untested(result: ScanResult) -> list[dict[str, Any]]:
    return [
        {
            "endpoint": clean_text(key, URL_LIMIT),
            "check": clean_text(item.check, _ID_LIMIT),
            "outcome": item.outcome,
            "reason": clean_text(item.reason, TEXT_LIMIT),
            "blocking": item.blocking,
        }
        for key, item in result.untested()[:MAX_LIST_ITEMS]
    ]


def scan_view(result: ScanResult, *, top: int = 10) -> dict[str, Any]:
    """A scan with its statistics and its ``top`` most severe findings."""
    from chaos_kitten.reporting.summary import sort_findings

    findings = sort_findings(result.findings)
    top_severity = result.max_severity()
    skipped = [c for c in result.coverage if c.skipped_reason]
    failure = getattr(result, "failure", None)  # newer results classify failures
    return {
        "scan_id": clean_text(result.id, _ID_LIMIT),
        "name": clean_optional(result.name, SHORT_LIMIT),
        "status": result.status.value,
        "failure": clean_optional(failure, 32),
        "target": clean_text(result.target, URL_LIMIT),
        "started_at": _iso(result.started_at),
        "finished_at": _iso(result.finished_at),
        "tool_version": clean_text(result.tool_version, 32),
        "stats": stats_view(result.stats),
        "counts": severity_counts(findings),
        "max_severity": top_severity.value if top_severity else None,
        "findings_total": len(findings),
        "endpoints_skipped": len(skipped),
        # No finding on these does not mean that they are safe.
        "endpoints_without_answer": len(result.untested(blocking=True)),
        "top_findings": [finding_row(f) for f in findings[: max(0, top)]],
        UNTRUSTED_KEY: {
            "api_title": clean_optional(result.api_title, SHORT_LIMIT),
            "spec_source": clean_optional(result.spec_source, URL_LIMIT),
            "errors": clean_list(
                result.errors, limit=TEXT_LIMIT, max_items=MAX_LIST_ITEMS
            ),
            "warnings": clean_list(
                result.warnings, limit=TEXT_LIMIT, max_items=MAX_LIST_ITEMS
            ),
            "skipped_endpoints": _skipped(result.coverage),
            "untested_endpoints": _untested(result),
        },
    }


def summary_view(summary: ScanSummary) -> dict[str, Any]:
    """One line of the scan history."""
    return {
        "scan_id": clean_text(summary.id, _ID_LIMIT),
        "name": clean_optional(summary.name, SHORT_LIMIT),
        "status": summary.status.value,
        "target": clean_text(summary.target, URL_LIMIT),
        "started_at": _iso(summary.started_at),
        "finished_at": _iso(summary.finished_at),
        "findings": summary.stats.findings,
        "max_severity": clean_optional(summary.max_severity, 16),
        "counts": {
            s.value: int(summary.stats.by_severity.get(s.value, 0))
            for s in sorted(Severity, key=lambda s: -s.rank)
        },
        UNTRUSTED_KEY: {"api_title": clean_optional(summary.api_title, SHORT_LIMIT)},
    }


# --------------------------------------------------------------- profiles, diff


def profile_view(profile: AttackProfile) -> dict[str, Any]:
    """One attack profile (built-in or a custom profile directory)."""
    return {
        "id": clean_text(profile.id, _ID_LIMIT),
        "name": clean_text(profile.name, SHORT_LIMIT),
        "category": clean_text(profile.category, 64),
        "check": clean_text(profile.check, 64),
        "severity": profile.severity.value,
        "default_enabled": profile.default_enabled,
        "experimental": profile.experimental,
        "cwe": clean_list(profile.cwe, limit=32, max_items=5),
        "owasp": clean_list(profile.owasp, limit=32, max_items=5),
        "tags": clean_list(profile.tags, limit=64, max_items=10),
        "description": clean_text(profile.description, 300),
    }


def diff_view(diff: SurfaceDiff) -> dict[str, Any]:
    """A security-aware spec diff: counts, then the changes (most severe first)."""
    changes = sorted(
        diff.all_changes, key=lambda item: (-item[1].severity.rank, item[0])
    )
    rows: list[dict[str, Any]] = []
    for key, change in changes[:MAX_DIFF_CHANGES]:
        rows.append(
            {
                "kind": change.kind.value,
                "severity": change.severity.value,
                "security_regression": change.kind.security_relevant
                and change.severity >= Severity.MEDIUM,
                UNTRUSTED_KEY: {
                    "endpoint": clean_text(key, URL_LIMIT),
                    "detail": clean_text(change.detail, TEXT_LIMIT),
                    "name": clean_optional(change.name, SHORT_LIMIT),
                },
            }
        )
    summary = diff.summary()
    return {
        "summary": {
            "added": int(summary["added"]),
            "removed": int(summary["removed"]),
            "changed": int(summary["changed"]),
            "unchanged": int(summary["unchanged"]),
            "security_regressions": int(summary["security_regressions"]),
            "max_severity": diff.max_severity.value,
        },
        "changes_total": len(changes),
        "changes": rows,
        UNTRUSTED_KEY: {
            "delta_endpoints": [
                clean_text(e.key, URL_LIMIT)
                for e in diff.delta_endpoints[:MAX_DIFF_CHANGES]
            ],
        },
    }


__all__ = [
    "MAX_EXCHANGES",
    "TrustedText",
    "diff_view",
    "finding_detail",
    "finding_row",
    "profile_view",
    "scan_view",
    "severity_counts",
    "stats_view",
    "summary_view",
]
