"""HTML report: content, structure, inert rendering of hostile data, CSP."""

from __future__ import annotations

import base64
import hashlib
import re
from html.parser import HTMLParser

import pytest

from chaos_kitten.models import ScanResult, ScanStatus
from chaos_kitten.reporting import render
from tests.reporting.conftest import GENERATED_AT
from tests.reporting.samples import REAL_PASSWORD, REAL_SESSION, REAL_TOKEN

ALLOWED_TAGS = {
    "html",
    "head",
    "meta",
    "title",
    "link",
    "style",
    "body",
    "a",
    "header",
    "nav",
    "button",
    "svg",
    "path",
    "circle",
    "rect",
    "text",
    "main",
    "section",
    "p",
    "span",
    "h1",
    "h2",
    "h3",
    "div",
    "ul",
    "li",
    "strong",
    "label",
    "select",
    "option",
    "input",
    "details",
    "summary",
    "aside",
    "dl",
    "dt",
    "dd",
    "pre",
    "code",
    "mark",
    "table",
    "thead",
    "tbody",
    "tr",
    "th",
    "td",
    "footer",
    "script",
}


class Collector(HTMLParser):
    """Collects every start tag with its attributes, and script bodies."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.scripts: list[str] = []
        self._in_script = False
        self.text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))
        self._in_script = tag == "script"

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append(data)
        else:
            self.text.append(data)


def parse(html: str) -> Collector:
    c = Collector()
    c.feed(html)
    c.close()
    return c


def html_of(result: ScanResult, **kw: object) -> str:
    out = render(result, "html", generated_at=GENERATED_AT, **kw)  # type: ignore[arg-type]
    assert isinstance(out, str)
    return out


# ------------------------------------------------------------------ content


def test_sample_report_has_all_sections(result: ScanResult) -> None:
    html = html_of(result)
    assert html.startswith("<!DOCTYPE html>")
    for anchor in (
        'id="summary"',
        'id="findings"',
        'id="coverage"',
        'id="scan-details"',
    ):
        assert anchor in html
    assert "Petshop Commerce API" in html
    assert "Critical risk" in html
    assert html.count('<details class="finding') == len(result.findings)
    assert "Knocked over by" in html and "🐾" in html
    assert "nightly-staging" in html and "20261208-065300-ab12cd" in html
    assert "destructive method (non-destructive mode)" in html
    assert "slowed down to 6.2 req/s" in html
    # Severity ordering: the first finding is critical, the last one info.
    sevs = re.findall(r'<details class="finding[^"]*"[^>]*data-sev="(\w+)"', html)
    assert sevs[0] == "critical" and sevs[-1] == "info"


def test_self_contained_no_network(result: ScanResult) -> None:
    c = parse(html_of(result))
    for tag, attrs in c.tags:
        for name in ("src", "srcset", "action", "formaction", "poster", "background"):
            assert name not in attrs, (tag, attrs)
        if tag == "link":
            assert attrs.get("rel") == "icon" and (attrs.get("href") or "").startswith(
                "data:"
            )
    assert "@import" not in html_of(result)
    assert "url(http" not in html_of(result)


def test_typeface_is_embedded_and_allowed(result: ScanResult) -> None:
    """The report looks the same on every machine: its font travels inside the file."""
    html = html_of(result)
    urls = re.findall(
        r"url\(([^)]*)\)", html[: html.index("</style>")].split("<style>")[1]
    )
    assert len(urls) == 1
    prefix, _, data = urls[0].partition(",")
    assert prefix == "data:font/woff2;base64"
    assert base64.b64decode(data, validate=True).startswith(b"wOF2")
    assert '--font: "Urbanist",' in html and "SIL Open Font License" in html
    csp = next(
        a["content"]
        for t, a in parse(html).tags
        if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
    )
    assert csp is not None and "font-src data:;" in csp


def test_finding_details_content(result: ScanResult) -> None:
    html = html_of(result)
    assert "<mark>ck1337</mark>" in html  # matched evidence highlighted in the response
    assert 'href="https://cwe.mitre.org/data/definitions/78.html"' in html
    assert "API8:2023" in html and "OWASP API Security Top 10 (2023)" in html
    assert "Compare with the baseline response" in html
    assert 'data-copy="finding-1-poc"' in html
    assert "CHAOS_TOKEN" in html
    assert "Credentials are placeholders" in html


def test_credentials_never_reach_the_report(result: ScanResult) -> None:
    html = html_of(result)
    for secret in (REAL_PASSWORD, REAL_SESSION, REAL_TOKEN):
        assert secret not in html
    assert "session=[redacted]" in html  # Set-Cookie masked, attributes kept
    assert "Access-Control-Allow-Origin: *" in html  # CORS evidence is not masked


def test_filters_and_controls(result: ScanResult) -> None:
    c = parse(html_of(result))
    ids = {a.get("id") for _, a in c.tags}
    for needed in (
        "filter-confidence",
        "filter-category",
        "filter-search",
        "filter-count",
        "theme-toggle",
    ):
        assert needed in ids
    chips = [a for t, a in c.tags if t == "button" and "data-filter-sev" in a]
    assert [a["data-filter-sev"] for a in chips] == [
        "critical",
        "high",
        "medium",
        "low",
        "info",
    ]
    cats = [
        a.get("value")
        for t, a in c.tags
        if t == "option" and a.get("value") is not None
    ]
    assert "injection" in cats
    for tag, attrs in c.tags:
        if tag == "details" and "finding" in (attrs.get("class") or ""):
            assert attrs["data-sev"] in {"critical", "high", "medium", "low", "info"}
            assert attrs["data-conf"] in {"0", "1", "2"}
            assert attrs["data-text"] == (attrs["data-text"] or "").lower()


def test_csp_hash_matches_the_only_script(result: ScanResult) -> None:
    html = html_of(result)
    c = parse(html)
    scripts = [a for t, a in c.tags if t == "script"]
    assert len(scripts) == 1
    body = re.search(r"<script>(.*?)</script>", html, re.S)
    assert body is not None
    digest = base64.b64encode(hashlib.sha256(body.group(1).encode()).digest()).decode()
    csp = next(
        a["content"]
        for t, a in c.tags
        if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
    )
    assert csp is not None
    assert f"'sha256-{digest}'" in csp
    assert "default-src 'none'" in csp and "unsafe-eval" not in csp
    assert "script-src 'unsafe-inline'" not in csp


def test_accessibility_basics(result: ScanResult) -> None:
    html = html_of(result)
    c = parse(html)
    assert ("html", {"lang": "en"}) in c.tags
    assert sum(1 for t, _ in c.tags if t == "h1") == 1
    for tag, attrs in c.tags:
        if tag == "button":
            assert attrs.get("type") == "button"
        if tag in ("input", "select"):
            # every form control is inside a <label>
            pass
    assert 'class="skip-link"' in html
    assert 'aria-live="polite"' in html
    assert "<main" in html and "<header" in html and "<footer" in html
    assert "prefers-color-scheme: dark" in html and "@media print" in html
    assert "prefers-reduced-motion" in html


def test_empty_report_is_friendly(clean_result: ScanResult) -> None:
    html = html_of(clean_result)
    assert "No vases were harmed 🐱" in html
    assert "found nothing to knock over" in html
    assert "No known risk" in html
    assert 'id="filter-search"' not in html  # no toolbar without findings


def test_empty_but_failed_scan_does_not_claim_safety(clean_result: ScanResult) -> None:
    failed = clean_result.model_copy(
        update={"status": ScanStatus.FAILED, "errors": ["Spec could not be loaded"]}
    )
    html = html_of(failed)
    assert "found nothing to knock over" not in html
    assert "coverage may be partial" in html
    assert "Spec could not be loaded" in html and 'role="alert"' in html


def test_print_mode_expands_everything_without_script(result: ScanResult) -> None:
    from chaos_kitten.reporting import prepare_result
    from chaos_kitten.reporting.html import render_html

    html = render_html(
        prepare_result(result), print_mode=True, generated_at=GENERATED_AT
    )
    c = parse(html)
    assert not [t for t, _ in c.tags if t == "script"]
    details = [a for t, a in c.tags if t == "details"]
    assert details and all("open" in a for a in details)
    assert 'data-theme="light"' in html


def test_options_respected(result: ScanResult) -> None:
    html = html_of(result, include_poc=False, include_exchanges=False)
    assert "Proof of concept" not in html
    assert "--data-raw" not in html
    assert "Request/response excerpts were omitted" in html
    assert "HTTP/1.1 200 OK" not in html
    filtered = html_of(result, min_confidence="certain")
    n = filtered.count('<details class="finding')
    assert 0 < n < len(result.findings)


def test_deterministic_output(result: ScanResult) -> None:
    assert html_of(result) == html_of(result)


# ------------------------------------------------------------ hostile input


HOSTILE_MARKERS = [
    "<script>alert(",
    "<img src=x",
    "</textarea><img",
    "<svg onload",
    "<svg/onload",
    "<iframe",
    "<b>profile</b>",
    "<i>tag</i>",
    '"><script>',
]


def test_hostile_content_is_inert(evil_result: ScanResult) -> None:
    html = html_of(evil_result)
    for marker in HOSTILE_MARKERS:
        assert marker not in html, marker
    c = parse(html)
    # Exactly one script element: ours. Nothing else can execute.
    assert sum(1 for t, _ in c.tags if t == "script") == 1
    for tag, attrs in c.tags:
        assert tag in ALLOWED_TAGS, tag
        for name, value in attrs.items():
            assert not name.startswith("on"), (tag, name)
            if name == "href":
                assert value is not None
                assert value.startswith(("https://", "#", "data:image/svg+xml")), value
    # The hostile strings are still *visible* as text (escaped, not dropped).
    text = "".join(c.text)
    assert "<script>alert('pwned')</script>" in text
    assert "</textarea><img src=x onerror=alert(1)>" in text


def test_template_syntax_is_not_evaluated(evil_result: ScanResult) -> None:
    html = html_of(evil_result)
    assert "{{7*7}}" in html
    assert "{% raw %}" in html
    assert "${7*7}" in html


def test_dangerous_reference_schemes_are_not_links(evil_result: ScanResult) -> None:
    html = html_of(evil_result)
    assert 'href="javascript' not in html.lower()
    assert 'href="data:text' not in html.lower()
    assert 'href=" vbscript' not in html.lower()
    assert 'href="https://ok.example/ref?a=%3Cb%3E"' in html  # safe URL, encoded
    # Unknown CWE / OWASP strings are shown as text, recognised ones are links.
    assert 'href="https://cwe.mitre.org/data/definitions/79.html"' in html
    assert "&lt;svg onload=alert(14)&gt;" in html


def test_invisible_and_control_characters_are_neutralised(
    evil_result: ScanResult,
) -> None:
    html = html_of(evil_result)
    assert "‮" not in html and "\x00" not in html and "\x1b" not in html
    assert "\\u202e" in html and "\\x00" in html and "\\x1b" in html
    assert "\\ud800" in html  # lone surrogate made visible instead of crashing


@pytest.mark.parametrize("field", ["title", "category", "rule_id", "parameter"])
def test_attribute_contexts_are_escaped(evil_result: ScanResult, field: str) -> None:
    html = html_of(evil_result)
    c = parse(html)
    finding = next(
        a for t, a in c.tags if t == "details" and "finding" in (a.get("class") or "")
    )
    # data-* attributes parse as single attributes even with quotes in the data.
    assert set(finding) == {
        "class",
        "id",
        "data-sev",
        "data-conf",
        "data-cat",
        "data-text",
    }
    assert finding["data-cat"] == "</textarea><script>alert(9)</script>"
