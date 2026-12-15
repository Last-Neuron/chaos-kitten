"""Report generation: HTML, JSON, Markdown, SARIF 2.1.0, JUnit XML and PDF.

Quick start::

    from chaos_kitten.reporting import render, write_reports, curl_command

    html = render(result, "html")
    paths = write_reports(result, Path("reports"), ["html", "sarif", "markdown"])
    print(curl_command(finding.evidence.exchanges[0]))

Every renderer treats scan content (response bodies, payloads, headers, spec
strings) as hostile: HTML is autoescaped and locked down with a CSP, Markdown
and XML are escaped, PoCs are shell-quoted with credentials replaced by
``"$CHAOS_TOKEN"``-style placeholders.
"""

from __future__ import annotations

from chaos_kitten.reporting.api import (
    FORMAT_EXTENSIONS,
    REPORT_FORMATS,
    normalize_format,
    render,
    report_basename,
    write_reports,
)
from chaos_kitten.reporting.html import render_html
from chaos_kitten.reporting.json_report import render_json
from chaos_kitten.reporting.junit import render_junit
from chaos_kitten.reporting.markdown import render_markdown
from chaos_kitten.reporting.pdf import html_to_pdf, pdf_available
from chaos_kitten.reporting.poc import (
    PLACEHOLDERS,
    TARGET_VARIABLE,
    curl_command,
    finding_poc,
    placeholders_in,
)
from chaos_kitten.reporting.sarif import build_sarif, render_sarif
from chaos_kitten.reporting.summary import (
    RiskScore,
    filter_findings,
    prepare_result,
    risk_score,
    sort_findings,
)

__all__ = [
    "FORMAT_EXTENSIONS",
    "PLACEHOLDERS",
    "REPORT_FORMATS",
    "TARGET_VARIABLE",
    "RiskScore",
    "build_sarif",
    "curl_command",
    "filter_findings",
    "finding_poc",
    "html_to_pdf",
    "normalize_format",
    "pdf_available",
    "placeholders_in",
    "prepare_result",
    "render",
    "render_html",
    "render_json",
    "render_junit",
    "render_markdown",
    "render_sarif",
    "report_basename",
    "risk_score",
    "sort_findings",
    "write_reports",
]
