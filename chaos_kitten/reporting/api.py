"""Public entry points: :func:`render` one format, :func:`write_reports` many."""

from __future__ import annotations

import logging
import os
import re
import secrets
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import get_args

from chaos_kitten.config.schema import ReportFormat
from chaos_kitten.exceptions import ReportError
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.reporting.html import render_html
from chaos_kitten.reporting.json_report import render_json
from chaos_kitten.reporting.junit import render_junit
from chaos_kitten.reporting.markdown import render_markdown
from chaos_kitten.reporting.pdf import _load_weasyprint, html_to_pdf
from chaos_kitten.reporting.sarif import render_sarif
from chaos_kitten.reporting.summary import prepare_result

__all__ = [
    "FORMAT_EXTENSIONS",
    "REPORT_FORMATS",
    "normalize_format",
    "render",
    "report_basename",
    "write_reports",
]

log = logging.getLogger(__name__)

#: Every supported format, in a sensible writing order.
REPORT_FORMATS: tuple[ReportFormat, ...] = get_args(ReportFormat)

#: File extension per format.
FORMAT_EXTENSIONS: dict[str, str] = {
    "html": ".html",
    "json": ".json",
    "markdown": ".md",
    "sarif": ".sarif",
    "junit": ".junit.xml",
    "pdf": ".pdf",
}

_ALIASES = {
    "md": "markdown",
    "gfm": "markdown",
    "htm": "html",
    "xml": "junit",
    "junit-xml": "junit",
    "sarif-json": "sarif",
}
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def normalize_format(fmt: str) -> ReportFormat:
    """Validate a format name (case-insensitive, with aliases like ``md``)."""
    key = str(fmt).strip().lower()
    key = _ALIASES.get(key, key)
    for known in REPORT_FORMATS:
        if key == known:
            return known
    raise ReportError(
        f"Unknown report format {fmt!r}.",
        hint=f"Choose from: {', '.join(REPORT_FORMATS)}",
    )


def _render_prepared(
    prepared: ScanResult,
    fmt: ReportFormat,
    *,
    include_poc: bool,
    include_exchanges: bool,
    spec_text: str | None,
    junit_fail_on: Severity,
    generated_at: datetime | None,
) -> str | bytes:
    if fmt == "html":
        return render_html(
            prepared,
            include_poc=include_poc,
            include_exchanges=include_exchanges,
            generated_at=generated_at,
        )
    if fmt == "json":
        return render_json(prepared)
    if fmt == "markdown":
        return render_markdown(prepared, include_poc=include_poc)
    if fmt == "sarif":
        return render_sarif(prepared, spec_text=spec_text)
    if fmt == "junit":
        return render_junit(prepared, fail_on=junit_fail_on)
    if fmt == "pdf":
        html = render_html(
            prepared,
            include_poc=include_poc,
            include_exchanges=include_exchanges,
            print_mode=True,
            generated_at=generated_at,
        )
        return html_to_pdf(html)
    raise ReportError(f"Unknown report format {fmt!r}.")  # pragma: no cover


def render(
    result: ScanResult,
    fmt: ReportFormat | str,
    *,
    include_poc: bool = True,
    include_exchanges: bool = True,
    min_confidence: Confidence | str | None = None,
    spec_text: str | None = None,
    junit_fail_on: Severity | str = Severity.LOW,
    generated_at: datetime | None = None,
) -> str | bytes:
    """Render ``result`` in one format.

    Args:
        result: the scan result (not modified).
        fmt: ``html`` | ``json`` | ``markdown`` | ``sarif`` | ``junit`` | ``pdf``.
        include_poc: add shell-safe curl PoCs (credentials as placeholders).
        include_exchanges: include request/response evidence.
        min_confidence: drop findings below this confidence.
        spec_text: the spec file's text, so SARIF results point at the right line.
        junit_fail_on: least severe finding that is a JUnit ``<failure>``.
        generated_at: timestamp shown in the HTML report (default: now).

    Returns:
        ``bytes`` for ``pdf``, ``str`` for every other format.

    Raises:
        ReportError: unknown format or rendering failure.
        DependencyError: ``pdf`` without WeasyPrint installed.
    """
    kind = normalize_format(fmt)
    prepared = prepare_result(
        result,
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        min_confidence=min_confidence,
    )
    return _render_prepared(
        prepared,
        kind,
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        spec_text=spec_text,
        junit_fail_on=Severity.parse(junit_fail_on),
        generated_at=generated_at,
    )


def report_basename(result: ScanResult) -> str:
    """Filesystem-safe base name: ``chaos-kitten-<scan id>``."""
    safe = _SAFE_NAME_RE.sub("_", result.id).strip("._")[:80]
    return f"chaos-kitten-{safe or 'scan'}"


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        with open(tmp, "xb") as fh:  # O_EXCL: never follows a planted symlink
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def write_reports(
    result: ScanResult,
    output_dir: str | Path,
    formats: Sequence[ReportFormat | str],
    *,
    basename: str | None = None,
    include_poc: bool = True,
    include_exchanges: bool = True,
    min_confidence: Confidence | str | None = None,
    spec_text: str | None = None,
    junit_fail_on: Severity | str = Severity.LOW,
    generated_at: datetime | None = None,
) -> dict[str, Path]:
    """Render ``formats`` and write them to ``output_dir``.

    Files are named ``<basename><ext>`` (default basename
    ``chaos-kitten-<scan id>``; extensions in :data:`FORMAT_EXTENSIONS`) and
    written atomically. All formats are validated — and PDF support checked —
    before anything is written.

    Returns:
        ``{format: path}`` for every written file, in the requested order.
    """
    kinds: list[ReportFormat] = list(
        dict.fromkeys(normalize_format(f) for f in formats)
    )
    if "pdf" in kinds:
        _load_weasyprint()  # fail fast with DependencyError, before writing anything
    name = basename if basename is not None else report_basename(result)
    if not name or _SAFE_NAME_RE.search(name) or name.startswith("."):
        raise ReportError(
            f"Invalid report base name {name!r}.",
            hint="Use letters, digits, '.', '_' and '-' only.",
        )
    out = Path(output_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportError(
            f"Cannot create report directory {str(out)!r}: {exc}"
        ) from exc
    if not out.is_dir():
        raise ReportError(f"Report path {str(out)!r} is not a directory.")

    prepared = prepare_result(
        result,
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        min_confidence=min_confidence,
    )
    fail_on = Severity.parse(junit_fail_on)
    written: dict[str, Path] = {}
    for kind in kinds:
        content = _render_prepared(
            prepared,
            kind,
            include_poc=include_poc,
            include_exchanges=include_exchanges,
            spec_text=spec_text,
            junit_fail_on=fail_on,
            generated_at=generated_at,
        )
        data = (
            content
            if isinstance(content, bytes)
            else content.encode("utf-8", errors="backslashreplace")
        )
        path = out / f"{name}{FORMAT_EXTENSIONS[kind]}"
        try:
            _atomic_write(path, data)
        except OSError as exc:
            raise ReportError(
                f"Cannot write {kind} report to {str(path)!r}: {exc}"
            ) from exc
        log.debug("wrote %s report: %s", kind, path)
        written[kind] = path
    return written
