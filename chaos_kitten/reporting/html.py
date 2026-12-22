"""Self-contained HTML report (inline CSS + a small vanilla-JS enhancer).

Security model — the report displays attacker-controlled content (response
bodies, reflected payloads, headers, spec strings):

* Jinja2 runs with ``autoescape=True`` and ``StrictUndefined``; untrusted data
  is only ever passed as *context values*, never compiled as a template, so
  ``{{7*7}}`` in a response stays literal text.
* Links are emitted only for http(s) URLs (:func:`safe_url`) and recognised
  CWE/OWASP ids — never ``javascript:`` or ``data:`` URLs.
* A Content-Security-Policy ``<meta>`` allows exactly one inline script, by
  SHA-256 hash, and no network access at all (``default-src 'none'``): even
  if escaping were bypassed, injected script would not run.
* The typeface is embedded as a ``data:`` font, the only font the policy allows.
* Invisible/bidi characters are made visible (:func:`neutralize`).

The JS only reads ``data-*`` attributes and ``textContent``; it never builds
HTML from data.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from importlib import resources
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup

from chaos_kitten.models.finding import Finding, mcp_location
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.scan import ScanResult, ScanStatus, UntestedCheck
from chaos_kitten.reporting._exchange import exchange_text
from chaos_kitten.reporting._text import (
    Segment,
    highlight,
    neutralize,
    paragraphs,
    safe_url,
    shorten,
)
from chaos_kitten.reporting.markdown import PROJECT_URL, format_duration
from chaos_kitten.reporting.poc import finding_poc, placeholders_in
from chaos_kitten.reporting.summary import (
    SEVERITY_ORDER,
    RiskScore,
    category_counts,
    duration_seconds,
    risk_score,
)
from chaos_kitten.reporting.taxonomy import (
    TaxonomyRef,
    category_label,
    cwe_ref,
    owasp_ref,
)

__all__ = ["render_html", "report_script_digest"]

_KNOWN_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options"})
_STATUS_CLASS = {
    ScanStatus.COMPLETED: "ok",
    ScanStatus.INCOMPLETE: "warn",
    ScanStatus.FAILED: "bad",
    ScanStatus.CANCELLED: "bad",
    ScanStatus.PENDING: "neutral",
    ScanStatus.RUNNING: "neutral",
}
_MAX_EXCHANGES = 3
#: How the embedded typeface starts; the PDF export fetches nothing else.
FONT_DATA_PREFIX = "data:font/woff2;base64,"
_GAUGE_RADIUS = 52.0


# ----------------------------------------------------------------- view model


@dataclass(frozen=True)
class ExchangeView:
    dom_id: str
    label: str
    request: list[Segment]
    request_note: str | None
    response: list[Segment] | None
    response_note: str | None
    status: int | None
    status_text: str
    status_class: str
    error: str | None
    elapsed: str | None


@dataclass(frozen=True)
class FindingView:
    index: int
    dom_id: str
    finding: Finding
    severity: str
    confidence: str
    confidence_rank: int
    category: str
    title: str
    method: str | None
    method_class: str
    path: str
    tool: str | None  # MCP tool the finding is about (``/mcp#tool.<name>``)
    parameter: str | None
    payload: str | None
    description: list[list[Segment]]
    remediation: list[list[Segment]]
    evidence_summary: str
    matched: list[str]
    exchanges: list[ExchangeView]
    baseline: ExchangeView | None
    hidden_exchanges: int
    poc: str | None
    poc_vars: list[str]
    references: list[TaxonomyRef]
    cwe: list[TaxonomyRef]
    owasp: list[TaxonomyRef]
    search: str
    detected_at: str
    accepted: str | None


@dataclass(frozen=True)
class UntestedRow:
    label: str
    check: str
    reason: str
    blocking: bool


@dataclass(frozen=True)
class CoverageRow:
    key: str
    method: str
    method_class: str
    path: str
    tool: str | None
    requires_auth: bool
    requests: int
    attack_cases: int
    findings: int
    worst: str | None
    worst_rank: int
    skipped_reason: str | None
    untested: list[UntestedRow]


@dataclass(frozen=True)
class Bar:
    key: str
    label: str
    count: int
    percent: float


@dataclass
class ReportView:
    result: ScanResult
    title: str
    target: str
    generated_at: str
    risk: RiskScore
    gauge_dash: str
    severity_bars: list[Bar]
    category_bars: list[Bar]
    findings: list[FindingView]
    coverage: list[CoverageRow]
    unanswered: int
    meta: list[tuple[str, str, bool]]
    status: str
    status_class: str
    duration: str
    endpoints: int
    include_poc: bool
    include_exchanges: bool
    print_mode: bool
    project_url: str = PROJECT_URL
    categories: list[tuple[str, int]] = field(default_factory=list)


def _fmt_dt(value: datetime | None) -> str:
    if value is None:
        return "—"
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _method_class(method: str | None) -> str:
    low = (method or "").lower()
    return low if low in _KNOWN_METHODS else "other"


def _status_class(status: int | None) -> str:
    if status is None:
        return "none"
    if status < 300:
        return "s2"
    if status < 400:
        return "s3"
    if status < 500:
        return "s4"
    return "s5"


def _exchange_view(
    exchange: Exchange,
    dom_id: str,
    label: str,
    keep: Sequence[str],
    focus: Sequence[str],
) -> ExchangeView:
    text = exchange_text(exchange, keep=keep, focus=focus)
    req_note = None
    if text.request_truncated_by_scanner:
        req_note = "Request body was truncated when recorded."
    elif text.request_omitted:
        req_note = f"{text.request_omitted:,} characters omitted from this excerpt."
    resp_note = None
    if text.response is not None:
        notes = []
        if text.response_omitted:
            notes.append(
                f"{text.response_omitted:,} characters omitted from this excerpt"
            )
        if text.response_truncated_by_scanner:
            notes.append(
                f"body truncated by the scanner ({text.response_size:,} bytes total)"
            )
        resp_note = ("; ".join(notes).capitalize() + ".") if notes else None
    status_text = (
        f"{text.status} {text.reason}".strip()
        if text.status is not None
        else "No response"
    )
    return ExchangeView(
        dom_id=dom_id,
        label=label,
        request=highlight(text.request, keep),
        request_note=req_note,
        response=highlight(text.response, focus) if text.response is not None else None,
        response_note=resp_note,
        status=text.status,
        status_text=status_text,
        status_class=_status_class(text.status),
        error=text.error,
        elapsed=f"{text.elapsed_ms:,.0f} ms" if text.elapsed_ms else None,
    )


def _display_poc(finding: Finding, base_url: str) -> str | None:
    """Multi-line PoC for humans; falls back to the stored single-line one."""
    if finding.evidence.exchanges:
        try:
            return finding_poc(finding, base_url=base_url, multiline=True)
        except Exception:  # noqa: BLE001 - never let one record break the report
            return finding.poc
    return finding.poc


def _finding_view(
    index: int, finding: Finding, include_poc: bool, base_url: str
) -> FindingView:
    dom_id = f"finding-{index}"
    keep = [finding.payload] if finding.payload else []
    matched = [neutralize(m) for m in finding.evidence.matched if isinstance(m, str)]
    focus = [*finding.evidence.matched, *keep]
    exchanges = [
        _exchange_view(
            ex,
            f"{dom_id}-ex{i}",
            "Attack exchange"
            if len(finding.evidence.exchanges) == 1
            else f"Exchange {i}",
            keep,
            focus,
        )
        for i, ex in enumerate(finding.evidence.exchanges[:_MAX_EXCHANGES], start=1)
    ]
    baseline = None
    if finding.evidence.baseline is not None:
        baseline = _exchange_view(
            finding.evidence.baseline,
            f"{dom_id}-base",
            "Baseline (benign request)",
            [],
            focus,
        )
    endpoint = finding.endpoint or ""
    path, tool, shown_parameter = mcp_location(finding.path, finding.parameter)
    parameter = None
    if shown_parameter:
        loc = f"{finding.location.value} · " if finding.location else ""
        parameter = neutralize(loc + shown_parameter)
    poc = _display_poc(finding, base_url) if include_poc and finding.poc else None
    search_bits = [
        finding.title,
        endpoint,
        finding.rule_id,
        finding.category,
        finding.parameter or "",
        finding.evidence.summary,
        finding.id,
        *finding.cwe,
        *finding.owasp,
        *finding.tags,
    ]
    return FindingView(
        index=index,
        dom_id=dom_id,
        finding=finding,
        severity=finding.severity.value,
        confidence=finding.confidence.value,
        confidence_rank=finding.confidence.rank,
        category=neutralize(category_label(finding.category)),
        title=neutralize(finding.title),
        method=finding.method.upper() if finding.method else None,
        method_class=_method_class(finding.method),
        path=neutralize(path or ("(scan-wide)" if not finding.method else "")),
        tool=neutralize(tool) if tool else None,
        parameter=parameter,
        payload=neutralize(finding.payload) if finding.payload else None,
        description=paragraphs(finding.description),
        remediation=paragraphs(finding.remediation),
        evidence_summary=neutralize(finding.evidence.summary),
        matched=matched,
        exchanges=exchanges,
        baseline=baseline,
        hidden_exchanges=max(0, len(finding.evidence.exchanges) - _MAX_EXCHANGES),
        poc=neutralize(poc) if poc else None,
        poc_vars=placeholders_in(poc) if poc else [],
        references=[
            TaxonomyRef(label=shorten(r, 200), url=safe_url(r))
            for r in finding.references
        ],
        cwe=[cwe_ref(c) for c in finding.cwe],
        owasp=[owasp_ref(o) for o in finding.owasp],
        search=shorten(" ".join(search_bits), 2_000).lower(),
        detected_at=_fmt_dt(finding.detected_at),
        accepted=_accepted_text(finding),
    )


def _accepted_text(finding: Finding) -> str | None:
    if finding.accepted is None:
        return None
    until = finding.accepted.until
    end = f" (until {until.isoformat()})" if until else ""
    return neutralize(finding.accepted.reason) + end


def _coverage_rows(result: ScanResult) -> list[CoverageRow]:
    per_endpoint: dict[str, list[Finding]] = {}
    for f in result.findings:
        if f.endpoint:
            per_endpoint.setdefault(f.endpoint, []).append(f)
    open_items: dict[str, list[UntestedCheck]] = {}
    for where_key, item in result.untested():
        open_items.setdefault(where_key, []).append(item)
    rows = []
    for cov in result.coverage:
        # MCP tools share their server's path; the key tells them apart.
        key = cov.key or f"{cov.method.upper()} {cov.path}"
        method, _, where = key.partition(" ")
        path, tool, _ = mcp_location(where or cov.path)
        found = per_endpoint.get(key, [])
        worst = max(found, key=lambda f: f.severity.rank).severity if found else None
        rows.append(
            CoverageRow(
                key=neutralize(key),
                method=neutralize(cov.method.upper()),
                method_class=_method_class(cov.method),
                path=neutralize(path or cov.path),
                tool=neutralize(tool) if tool else None,
                requires_auth=cov.requires_auth,
                requests=cov.requests,
                attack_cases=cov.attack_cases,
                findings=len(found),
                worst=worst.value if worst else None,
                worst_rank=worst.rank + 1 if worst else 0,
                skipped_reason=neutralize(cov.skipped_reason)
                if cov.skipped_reason
                else None,
                untested=[
                    UntestedRow(
                        label="not tested"
                        if item.outcome == "not_tested"
                        else "unclear",
                        check=neutralize(item.check.upper()),
                        reason=neutralize(item.reason),
                        blocking=item.blocking,
                    )
                    for item in open_items.get(cov.key, [])
                ],
            )
        )
    return rows


def _meta(result: ScanResult, duration: str) -> list[tuple[str, str, bool]]:
    stats = result.stats
    rows: list[tuple[str, str, bool]] = [
        ("Scan ID", result.id, True),
        ("Target", result.target, True),
    ]
    if result.name:
        rows.append(("Scan name", result.name, False))
    if result.api_title:
        rows.append(("API", result.api_title, False))
    if result.spec_source:
        rows.append(("Specification", result.spec_source, True))
    rows += [
        ("Status", result.status.value, False),
        ("Started", _fmt_dt(result.started_at), False),
        ("Finished", _fmt_dt(result.finished_at), False),
        ("Duration", duration, False),
    ]
    if result.kind != "audit":
        rows += [
            (
                "Requests",
                f"{stats.requests_sent:,} sent · {stats.requests_blocked:,} blocked · "
                f"{stats.requests_failed:,} failed",
                False,
            ),
            ("Attack cases", f"{stats.attack_cases:,}", False),
        ]
    rows += [
        ("Tool version", result.tool_version or "unknown", True),
    ]
    if result.config_digest:
        rows.append(("Config digest", result.config_digest[:16], True))
    return [(label, neutralize(value), mono) for label, value, mono in rows]


def build_view(
    result: ScanResult,
    *,
    include_poc: bool = True,
    include_exchanges: bool = True,
    print_mode: bool = False,
    generated_at: datetime | None = None,
) -> ReportView:
    """Build the template context for an already prepared ``result``."""
    findings = list(result.findings)
    total = len(findings)
    counts = result.counts()
    risk = risk_score(findings)
    circumference = 2 * 3.141592653589793 * _GAUGE_RADIUS
    gauge_dash = f"{circumference * risk.score / 100:.2f} {circumference:.2f}"
    severity_bars = [
        Bar(
            key=s.value,
            label=s.value.capitalize(),
            count=counts[s.value],
            percent=round(100.0 * counts[s.value] / total, 1) if total else 0.0,
        )
        for s in SEVERITY_ORDER
    ]
    cats = category_counts(findings)
    top = cats[0][1] if cats else 0
    category_bars = [
        Bar(
            key=neutralize(name),
            label=neutralize(name),
            count=n,
            percent=round(100.0 * n / top, 1) if top else 0.0,
        )
        for name, n in cats[:6]
    ]
    try:
        host = urlsplit(result.target).hostname or result.target
    except ValueError:
        host = result.target
    duration = format_duration(duration_seconds(result))
    return ReportView(
        result=result,
        title=neutralize(result.api_title or host),
        target=neutralize(result.target),
        generated_at=_fmt_dt(generated_at or datetime.now(timezone.utc)),
        risk=risk,
        gauge_dash=gauge_dash,
        severity_bars=severity_bars,
        category_bars=category_bars,
        findings=[
            _finding_view(i, f, include_poc, result.target)
            for i, f in enumerate(findings, start=1)
        ],
        coverage=_coverage_rows(result),
        unanswered=len(result.untested(blocking=True)),
        meta=_meta(result, duration),
        status=result.status.value,
        status_class=_STATUS_CLASS.get(result.status, "neutral"),
        duration=duration,
        endpoints=result.stats.endpoints or len(result.coverage),
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        print_mode=print_mode,
        categories=[(neutralize(n), c) for n, c in cats],
    )


# ------------------------------------------------------------------ rendering


@lru_cache(maxsize=1)
def _environment() -> Environment:
    return Environment(
        loader=PackageLoader("chaos_kitten.reporting", "templates"),
        autoescape=True,  # always on: the report shows attacker-controlled content
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )


@lru_cache(maxsize=4)
def _asset(name: str) -> str:
    return (
        resources.files("chaos_kitten.reporting")
        .joinpath("templates")
        .joinpath(name)
        .read_text(encoding="utf-8")
    )


@lru_cache(maxsize=1)
def _font_face() -> str:
    """The report's typeface as a ``data:`` font, so the file looks the same everywhere."""
    font = (
        resources.files("chaos_kitten.reporting")
        .joinpath("templates")
        .joinpath("fonts")
        .joinpath("urbanist-latin.woff2")
        .read_bytes()
    )
    return (
        "/* Urbanist, Copyright 2021 The Urbanist Project Authors "
        "(https://github.com/coreyhu/Urbanist), SIL Open Font License 1.1 */\n"
        '@font-face { font-family: "Urbanist"; font-style: normal; font-weight: 100 900; '
        f"src: url({FONT_DATA_PREFIX}{base64.b64encode(font).decode()}) "
        'format("woff2"); }\n'
    )


def _digest(script: str) -> str:
    return base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode()


def report_script_digest() -> str:
    """Base64 SHA-256 of the report's single inline script (a CSP hash source).

    The report allows exactly this script in its own ``<meta>`` policy. The
    dashboard allows it too (``script-src 'sha256-<digest>'``), because a
    report it opens in a pop-up / sandboxed ``srcdoc`` frame inherits the
    dashboard's policy as well. Only the trusted packaged script matches.
    """
    return _digest(_asset("report.js"))


def _csp(script: str) -> str:
    return (
        "default-src 'none'; img-src data:; font-src data:; style-src 'unsafe-inline'; "
        f"script-src 'sha256-{_digest(script)}'; base-uri 'none'; form-action 'none'"
    )


def render_html(
    result: ScanResult,
    *,
    include_poc: bool = True,
    include_exchanges: bool = True,
    print_mode: bool = False,
    generated_at: datetime | None = None,
) -> str:
    """Render an already prepared ``result`` as one self-contained HTML page.

    ``print_mode`` renders every finding expanded, in the light theme and
    without JavaScript (used for PDF export).
    """
    view = build_view(
        result,
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        print_mode=print_mode,
        generated_at=generated_at,
    )
    script = "" if print_mode else _asset("report.js")
    context: dict[str, Any] = {
        "v": view,
        "css": Markup(_font_face() + _asset("report.css")),  # noqa: S704 - trusted package asset
        "js": Markup(script),  # noqa: S704 - trusted package asset
        "csp": _csp(script),
    }
    return _environment().get_template("report.html.j2").render(context)
