"""GitHub-flavoured Markdown summary for PR comments and CI job summaries.

Designed for ``$GITHUB_STEP_SUMMARY`` and pull-request comments: a status
table, severity counts, a top-findings table and collapsible ``<details>`` per
finding. Output is capped below GitHub's 65,536-character comment limit.

Every untrusted string goes through :func:`md_inline`, :func:`md_code` or
:func:`md_fence`, which neutralise Markdown/HTML syntax, ``@mentions`` and
code-fence breakouts.
"""

from __future__ import annotations

import html
import re
from collections import Counter

from chaos_kitten.models.finding import Finding, location_label, mcp_location
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.reporting._exchange import exchange_text
from chaos_kitten.reporting._text import neutralize, paragraphs, safe_url, shorten
from chaos_kitten.reporting.poc import finding_poc
from chaos_kitten.reporting.summary import (
    SEVERITY_ORDER,
    duration_seconds,
    risk_score,
)
from chaos_kitten.reporting.taxonomy import category_label, cwe_ref, owasp_ref

__all__ = [
    "MAX_MARKDOWN_CHARS",
    "format_duration",
    "md_code",
    "md_fence",
    "md_inline",
    "render_markdown",
]

#: Hard cap (GitHub PR comments are limited to 65,536 characters).
MAX_MARKDOWN_CHARS = 60_000
PROJECT_URL = "https://github.com/Last-Neuron/chaos-kitten"

SEVERITY_ICON = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}
STATUS_ICON = {
    ScanStatus.COMPLETED: "✅",
    ScanStatus.INCOMPLETE: "⚠️",
    ScanStatus.FAILED: "❌",
    ScanStatus.CANCELLED: "🛑",
    ScanStatus.PENDING: "⏳",
    ScanStatus.RUNNING: "⏳",
}

_MD_SPECIAL_RE = re.compile(r"([\\`*_{}\[\]()#+!|~>-])")
_BACKTICK_RUN_RE = re.compile(r"`+")


def _md_escape(text: str) -> str:
    escaped = html.escape(text, quote=False)
    escaped = _MD_SPECIAL_RE.sub(r"\\\1", escaped)
    return escaped.replace("@", "&#64;")


def md_inline(text: str | None, limit: int = 300) -> str:
    """Escape untrusted text for a single Markdown line or table cell."""
    return _md_escape(shorten(text, limit))


def md_code(text: str | None, limit: int = 200) -> str:
    """Inline code safe inside tables and ``<summary>`` (HTML ``<code>``)."""
    flat = html.escape(shorten(text, limit), quote=True)
    return "<code>" + flat.replace("|", "&#124;").replace("@", "&#64;") + "</code>"


def md_fence(text: str, lang: str = "") -> str:
    """A fenced code block whose fence can never be closed by ``text``."""
    body = neutralize(text)
    longest = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(body)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def _md_prose(text: str | None) -> str:
    """Escape multi-paragraph prose, keeping `backtick` spans as code."""
    out = []
    for para in paragraphs(text):
        pieces = [
            md_code(seg.text, 500)
            if seg.hit
            else _md_escape(re.sub(r"\s+", " ", seg.text))
            for seg in para
        ]
        out.append("".join(pieces))
    return "\n\n".join(out)


def format_duration(seconds: float) -> str:
    """``84.2`` -> ``"1m 24s"``; sub-minute values keep one decimal."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, secs = divmod(int(round(seconds)), 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def _sev(finding: Finding) -> str:
    value = finding.severity.value
    return f"{SEVERITY_ICON[value]} {value.capitalize()}"


def _links(finding: Finding) -> str:
    items = []
    for cwe in finding.cwe:
        ref = cwe_ref(cwe)
        items.append(
            f"[{md_inline(ref.label)}]({ref.url})" if ref.url else md_inline(ref.label)
        )
    for owasp in finding.owasp:
        ref = owasp_ref(owasp)
        items.append(
            f"[{md_inline(ref.label)}]({ref.url})" if ref.url else md_inline(ref.label)
        )
    return " · ".join(items)


def _detail(finding: Finding, index: int, include_poc: bool, base_url: str) -> str:
    endpoint = _place(finding)
    lines = [
        "<details>",
        f"<summary><strong>{index}. {SEVERITY_ICON[finding.severity.value]} "
        f"{html.escape(finding.severity.value.upper())}</strong> · "
        f"{md_inline(finding.title, 160)} — {md_code(endpoint, 160)}</summary>",
        "",
    ]
    meta = [
        f"**Rule:** {md_code(finding.rule_id)}",
        f"**Confidence:** {md_inline(finding.confidence.value)}",
        f"**Category:** {md_inline(category_label(finding.category))}",
    ]
    _, tool, parameter = mcp_location(finding.path, finding.parameter)
    if tool:
        meta.append(f"**MCP tool:** {md_code(tool)}")
    if parameter:
        where = f"{finding.location.value}: " if finding.location else ""
        meta.append(f"**Parameter:** {md_code(where + parameter)}")
    links = _links(finding)
    if links:
        meta.append(f"**Classification:** {links}")
    lines += [" · ".join(meta), ""]
    if finding.accepted is not None:
        until = finding.accepted.until
        lines += [
            f"**Accepted{f' until {until.isoformat()}' if until else ''}:** "
            + md_inline(finding.accepted.reason, 1_000),
            "",
        ]
    if finding.description:
        lines += [_md_prose(finding.description), ""]
    lines.append(f"**Evidence:** {md_inline(finding.evidence.summary, 1_000)}")
    if finding.evidence.matched:
        matched = ", ".join(md_code(m, 120) for m in finding.evidence.matched[:10])
        lines.append(f"Matched: {matched}")
    lines.append("")
    if finding.payload:
        lines += ["**Payload**", "", md_fence(shorten(finding.payload, 1_000)), ""]
    if finding.evidence.exchanges:
        keep = [finding.payload] if finding.payload else []
        text = exchange_text(
            finding.evidence.exchanges[0],
            keep=keep,
            focus=[*finding.evidence.matched, *keep],
            request_limit=1_200,
            response_limit=1_500,
        )
        lines += ["<details><summary>Request &amp; response</summary>", ""]
        lines += [md_fence(text.request, "http"), ""]
        if text.response is not None:
            lines += [md_fence(text.response, "http"), ""]
        elif text.error:
            lines += [f"_No response:_ {md_inline(text.error)}", ""]
        lines += ["</details>", ""]
    if include_poc and finding.poc:
        poc = finding.poc
        if finding.evidence.exchanges:
            try:
                poc = finding_poc(finding, base_url=base_url, multiline=True) or poc
            except Exception:  # noqa: BLE001 - keep the stored single-line PoC
                poc = finding.poc
        lines += ["**Proof of concept**", "", md_fence(poc, "bash"), ""]
    if finding.remediation:
        lines += ["**Remediation**", "", _md_prose(finding.remediation), ""]
    refs = [u for u in (safe_url(r) for r in finding.references) if u]
    if refs:
        lines.append(
            "**References:** " + " · ".join(f"<{html.escape(u)}>" for u in refs[:8])
        )
        lines.append("")
    lines.append("</details>")
    return "\n".join(lines)


def _header(result: ScanResult) -> list[str]:
    risk = risk_score(result.findings)
    stats = result.stats
    status = result.status
    skipped = sum(1 for c in result.coverage if c.skipped_reason)
    accepted = result.accepted_count()
    endpoints = stats.endpoints or len(result.coverage)
    lines = [
        "## 🐾 Chaos Kitten security report",
        "",
        f"> **{risk.label}** — risk score **{risk.score}/100** · "
        f"**{len(result.findings)}** finding{'s' if len(result.findings) != 1 else ''}",
        "",
        "| | |",
        "|:--|:--|",
        f"| **Target** | {md_code(result.target)} |",
    ]
    if result.api_title:
        lines.append(f"| **API** | {md_inline(result.api_title)} |")
    lines += [
        f"| **Status** | {STATUS_ICON.get(status, '')} {status.value} |",
        f"| **Duration** | {format_duration(duration_seconds(result))} |",
    ]
    if result.kind == "audit":
        lines.append(f"| **Files** | {endpoints:,} |")
    else:
        lines += [
            f"| **Endpoints** | {endpoints:,}"
            + (f" ({skipped} skipped)" if skipped else "")
            + " |",
            f"| **Requests** | {stats.requests_sent:,} sent · {stats.requests_blocked:,} blocked"
            f" · {stats.requests_failed:,} failed |",
        ]
    lines += [
        *([f"| **Accepted** | {accepted} (see below) |"] if accepted else []),
        f"| **Scan ID** | {md_code(result.id)} |",
        "",
    ]
    return lines


def _counts(result: ScanResult) -> list[str]:
    counts = result.counts()
    lines = ["### Findings by severity", "", "| Severity | Count |", "|:--|--:|"]
    for sev in SEVERITY_ORDER:
        lines.append(
            f"| {SEVERITY_ICON[sev.value]} {sev.value.capitalize()} | {counts[sev.value]} |"
        )
    lines += [f"| **Total** | **{len(result.findings)}** |", ""]
    return lines


def _top_table(findings: list[Finding], limit: int, place: str) -> list[str]:
    lines = [
        "### Top findings",
        "",
        f"| # | Severity | Confidence | Finding | {place} |",
        "|--:|:--|:--|:--|:--|",
    ]
    for i, f in enumerate(findings[:limit], start=1):
        lines.append(
            f"| {i} | {_sev(f)} | {md_inline(f.confidence.value)} "
            f"| {md_inline(f.title, 120)}{' _(accepted)_' if f.accepted else ''} "
            f"| {md_code(_place(f), 120)} |"
        )
    if len(findings) > limit:
        lines.append(f"| | | | _…and {len(findings) - limit} more_ | |")
    lines.append("")
    return lines


def _place(finding: Finding) -> str:
    where = location_label(finding.method, finding.path) or "(scan-wide)"
    return f"{where}:{finding.source.line}" if finding.source else where


def _notes(result: ScanResult) -> list[str]:
    lines: list[str] = []
    if result.errors:
        lines += ["> [!CAUTION]", "> **Errors**"]
        lines += [f"> - {md_inline(e, 400)}" for e in result.errors[:20]]
        lines.append("")
    if result.warnings:
        lines += ["> [!WARNING]", "> **Warnings**"]
        lines += [f"> - {md_inline(w, 400)}" for w in result.warnings[:20]]
        lines.append("")
    return lines


def _untested(result: ScanResult) -> list[str]:
    """Endpoints without an answer from the two-user test."""
    items = result.untested()
    named = [(key, item) for key, item in items if item.blocking]
    lines: list[str] = []
    if named:
        lines += [
            "### Not a pass: no answer on BOLA",
            "",
            "| Endpoint | | Why |",
            "|:--|:--|:--|",
        ]
        for key, item in named[:30]:
            said = "not tested" if item.outcome == "not_tested" else "unclear"
            lines.append(
                f"| {md_code(key, 120)} | {said} | {md_inline(item.reason, 400)} |"
            )
        if len(named) > 30:
            lines.append(f"| _…and {len(named) - 30} more_ | | |")
        lines.append("")
    reasons = Counter(item.reason for _, item in items if not item.blocking)
    for reason, count in reasons.items():
        lines += [
            f"_{count} endpoint{'s' if count != 1 else ''} not tested for BOLA: "
            f"{md_inline(reason, 200)}._",
            "",
        ]
    return lines


def render_markdown(
    result: ScanResult,
    *,
    include_poc: bool = True,
    max_details: int = 25,
    top: int = 10,
    max_chars: int = MAX_MARKDOWN_CHARS,
) -> str:
    """Render an already prepared ``result`` as GitHub-flavoured Markdown."""
    findings = list(result.findings)
    audit = result.kind == "audit"
    parts = _header(result) + _notes(result)
    if not findings:
        parts += ["### 🐱 No vases were harmed", ""]
        if result.status == ScanStatus.COMPLETED:
            what = "read every agent file" if audit else "prowled every endpoint"
            but = (
                " Some endpoints gave no answer, so this is not a pass yet."
                if result.untested(blocking=True)
                else ""
            )
            parts.append(f"The kitten {what} and found nothing to knock over.{but}")
        else:
            parts.append(
                f"No findings — but the scan is **{result.status.value}**, "
                "so coverage may be partial."
            )
        parts.append("")
    else:
        parts += _counts(result) + _top_table(
            findings, top, "File" if audit else "Endpoint"
        )

    parts += _untested(result)

    footer = (
        f"<sub>Knocked over by [Chaos Kitten]({PROJECT_URL}) 🐾"
        + (f" v{md_inline(result.tool_version, 40)}" if result.tool_version else "")
        + "</sub>\n"
    )
    out = "\n".join(parts)
    budget = max_chars - len(footer) - 200
    if findings:
        details = ["### Details", ""]
        shown = 0
        for i, finding in enumerate(findings[:max_details], start=1):
            block = _detail(finding, i, include_poc, result.target)
            if len(out) + sum(len(d) + 2 for d in details) + len(block) > budget:
                break
            details += [block, ""]
            shown += 1
        if shown:
            out += "\n" + "\n".join(details)
        if shown < len(findings):
            out += (
                f"\n_{len(findings) - shown} more finding(s) not detailed here — "
                "see the HTML or SARIF report._\n"
            )
    if len(out) > budget:  # e.g. thousands of warnings: hard stop
        out = out[:budget].rsplit("\n", 1)[0] + "\n\n_…report truncated._\n"
    return out.rstrip() + "\n\n" + footer
