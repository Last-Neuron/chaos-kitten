"""PDF export through the optional WeasyPrint dependency.

The PDF is the HTML report rendered in print mode (light theme, every finding
expanded, no JavaScript). WeasyPrint is given a URL fetcher that refuses every
request, so nothing in a report can make the renderer touch the network or
the local filesystem.
"""

from __future__ import annotations

import importlib
from typing import Any

from chaos_kitten.exceptions import DependencyError, ReportError

__all__ = ["html_to_pdf", "pdf_available"]


def _load_weasyprint() -> Any:
    """Import WeasyPrint lazily (heavy, needs system libraries)."""
    try:
        return importlib.import_module("weasyprint")
    except ImportError as exc:  # also OSError-derived failures surface below
        raise DependencyError("PDF reports", "pdf") from exc
    except OSError as exc:  # pragma: no cover - missing pango/cairo system libs
        raise DependencyError("PDF reports", "pdf") from exc


def pdf_available() -> bool:
    """Whether PDF rendering can work in this environment."""
    try:
        _load_weasyprint()
    except DependencyError:
        return False
    return True


def _deny_fetch(url: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
    raise ValueError(f"external resources are disabled in reports: {url[:100]!r}")


def html_to_pdf(html: str, *, weasyprint: Any | None = None) -> bytes:
    """Convert print-mode report HTML to PDF bytes.

    Raises:
        DependencyError: WeasyPrint is not installed (``chaos-kitten[pdf]``).
        ReportError: WeasyPrint failed to render the document.
    """
    module = weasyprint if weasyprint is not None else _load_weasyprint()
    try:
        document = module.HTML(string=html, base_url=None, url_fetcher=_deny_fetch)
        data = document.write_pdf()
    except DependencyError:  # pragma: no cover - defensive
        raise
    except Exception as exc:  # noqa: BLE001 - third-party renderer
        raise ReportError(f"PDF rendering failed: {exc}") from exc
    if not isinstance(data, (bytes, bytearray)):
        raise ReportError("PDF rendering produced no data")
    return bytes(data)
