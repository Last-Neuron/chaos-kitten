"""Report rendering for ``GET /api/v1/scans/{id}/report``, cached in the run directory.

Reports of finished scans are rendered once per format and kept in
``<run dir>/reports/`` (they are rebuilt when ``scan.json`` is newer than the
cached file). Reports of scans still running are rendered on the fly and not
cached. The format comes from a fixed list and names the file, and cached
files are opened without following symlinks, so no request can make the
server read anything else.
"""

from __future__ import annotations

import html as html_lib
import os
import re
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from chaos_kitten.config.schema import ReportFormat
from chaos_kitten.engine.store import SCAN_FILE, RunStore
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.reporting import (
    FORMAT_EXTENSIONS,
    normalize_format,
    render,
    report_basename,
)

#: ``Content-Type`` per report format.
CONTENT_TYPES: Final[dict[str, str]] = {
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "markdown": "text/markdown; charset=utf-8",
    "sarif": "application/sarif+json",
    "junit": "application/xml; charset=utf-8",
    "pdf": "application/pdf",
}

#: CSP for an HTML report whose own policy cannot be read (no scripts at all).
FALLBACK_REPORT_CSP: Final = (
    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

_META_CSP_RE: Final = re.compile(
    r"""<meta\s+http-equiv=["']Content-Security-Policy["']\s+content=(["'])(.*?)\1""",
    re.IGNORECASE | re.DOTALL,
)
#: What a policy copied into a response header may contain (printable ASCII).
_HEADER_SAFE_RE: Final = re.compile(r"^[\x20-\x7e]+$")
_MAX_SPEC_TEXT: Final = 10 * 1024 * 1024
#: Spec file names the server writes into a run directory (see the manager).
_RUN_DIR_SPECS: Final = ("spec.json", "spec.yaml", "spec.graphql")


@dataclass(frozen=True)
class RenderedReport:
    """A report ready to be sent."""

    content: bytes
    fmt: ReportFormat
    filename: str
    cached: bool

    @property
    def media_type(self) -> str:
        return CONTENT_TYPES[self.fmt]


def parse_format(value: str) -> ReportFormat:
    """Validate a report format name (aliases like ``md`` accepted).

    Raises:
        ReportError: unknown format.
    """
    return normalize_format(value)


def report_csp(html: bytes) -> str:
    """The CSP an HTML report declares in its ``<meta>`` tag, plus ``frame-ancestors``."""
    head = html[:65536].decode("utf-8", errors="replace")
    match = _META_CSP_RE.search(head)
    if match is None:
        return FALLBACK_REPORT_CSP
    policy = html_lib.unescape(match.group(2)).strip().rstrip(";").strip()
    if not policy or not _HEADER_SAFE_RE.match(policy):
        return FALLBACK_REPORT_CSP
    return f"{policy}; frame-ancestors 'none'"


def content_disposition(filename: str, *, inline: bool) -> str:
    """``attachment``/``inline`` with an ASCII ``filename`` and an RFC 5987 ``filename*``."""
    kind = "inline" if inline else "attachment"
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    return f"{kind}; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"


def _reporting_options(store: RunStore, scan_id: str) -> dict[str, Any]:
    """``include_poc`` / ``include_exchanges`` / ``min_confidence`` from the scan's config."""
    config = store.load_config(scan_id) or {}
    reporting = config.get("reporting") if isinstance(config, dict) else None
    options: dict[str, Any] = {}
    if isinstance(reporting, dict):
        for key in ("include_poc", "include_exchanges"):
            if isinstance(reporting.get(key), bool):
                options[key] = reporting[key]
        if reporting.get("min_confidence") in ("tentative", "firm", "certain"):
            options["min_confidence"] = reporting["min_confidence"]
    return options


def _spec_text(store: RunStore, result: ScanResult) -> str | None:
    """The uploaded spec's text (for SARIF line numbers); only files in the run directory."""
    if not result.spec_source:
        return None
    run_dir = store.path(result.id)
    source = Path(result.spec_source)
    if source.parent != run_dir or source.name not in _RUN_DIR_SPECS:
        return None
    try:
        data = _read_regular_file(source, limit=_MAX_SPEC_TEXT)
    except OSError:
        return None
    return data.decode("utf-8", errors="replace") if data is not None else None


def _read_regular_file(path: Path, *, limit: int | None = None) -> bytes | None:
    """Read ``path`` if it is a regular file (never through a symlink)."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)  # never hang on a planted FIFO
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode):
            return None
        if limit is not None and info.st_size > limit:
            return None
        return fh.read()


def _cache_valid(cache: Path, scan_file: Path) -> bool:
    try:
        if cache.is_symlink() or not cache.is_file() or not scan_file.is_file():
            return False
        return cache.stat().st_mtime_ns >= scan_file.stat().st_mtime_ns
    except OSError:
        return False


def _write_cache(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def get_report(
    store: RunStore, result: ScanResult, fmt: ReportFormat
) -> RenderedReport:
    """Serve a cached report or render (and, for finished scans, cache) one.

    Blocking; run it in a thread.

    Raises:
        ReportError: rendering failed.
        DependencyError: ``pdf`` without WeasyPrint.
    """
    filename = f"{report_basename(result)}{FORMAT_EXTENSIONS[fmt]}"
    run_dir = store.path(result.id)
    cache = store.reports_dir(result.id) / filename
    terminal = result.status.is_terminal
    if terminal and _cache_valid(cache, run_dir / SCAN_FILE):
        try:
            data = _read_regular_file(cache)
        except OSError:
            data = None
        if data is not None:
            return RenderedReport(content=data, fmt=fmt, filename=filename, cached=True)
    options = _reporting_options(store, result.id)
    content = render(result, fmt, spec_text=_spec_text(store, result), **options)
    data = (
        content
        if isinstance(content, bytes)
        else content.encode("utf-8", "backslashreplace")
    )
    if terminal:
        try:
            cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            _write_cache(cache, data)
        except OSError:
            pass  # a read-only data directory still gets its report, just uncached
    return RenderedReport(content=data, fmt=fmt, filename=filename, cached=False)


__all__ = [
    "CONTENT_TYPES",
    "FALLBACK_REPORT_CSP",
    "RenderedReport",
    "content_disposition",
    "get_report",
    "parse_format",
    "report_csp",
]
