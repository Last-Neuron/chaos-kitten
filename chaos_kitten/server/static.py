"""Serve the dashboard SPA from ``chaos_kitten/server/static``.

* ``/assets/*`` — content-hashed build output: cached for a year
  (``immutable``); a missing asset is a ``404`` (never ``index.html``, which a
  browser would try to run as JavaScript);
* other existing top-level files (favicon, logos, ``theme-init.js``) —
  revalidated on every use (``no-cache``);
* anything else — ``index.html`` (history-API routing of the SPA).

Paths are resolved inside the static directory only: ``..``, dot-files,
backslashes, NUL bytes and symlinks pointing outside are refused. When the
dashboard has not been built, a small built-in page explains how to build it;
the API keeps working.
"""

from __future__ import annotations

import hashlib
import mimetypes
from email.utils import formatdate
from pathlib import Path
from typing import Final

from starlette.requests import Request
from starlette.responses import FileResponse, HTMLResponse, Response

from chaos_kitten._version import __version__
from chaos_kitten.server.errors import error_response

IMMUTABLE: Final = "public, max-age=31536000, immutable"
REVALIDATE: Final = "no-cache"

# Some platforms' mime tables lack these (Windows registry, minimal containers).
for _ext, _type in (
    (".js", "text/javascript"),
    (".mjs", "text/javascript"),
    (".css", "text/css"),
    (".svg", "image/svg+xml"),
    (".webp", "image/webp"),
    (".woff2", "font/woff2"),
    (".woff", "font/woff"),
    (".json", "application/json"),
    (".map", "application/json"),
    (".webmanifest", "application/manifest+json"),
):
    mimetypes.add_type(_type, _ext)

MISSING_DASHBOARD_PAGE: Final = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chaos Kitten — dashboard not built</title>
<style>
  :root {{ color-scheme: dark light; }}
  body {{ font: 16px/1.6 system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0;
         background: #0c0a12; color: #ece9f5; display: grid; place-items: center; min-height: 100vh; }}
  main {{ max-width: 40rem; padding: 2rem; }}
  h1 {{ font-size: 1.6rem; margin: 0 0 .5rem; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
  pre {{ background: #1b1726; border: 1px solid #2e2840; border-radius: .5rem; padding: 1rem; overflow-x: auto; }}
  a {{ color: #c4a7ff; }}
  .muted {{ color: #a59fb8; font-size: .9rem; }}
</style>
</head>
<body>
<main>
  <h1>&#128008; The dashboard is not built yet</h1>
  <p>The kitten found the API but not the web dashboard. This happens when
  Chaos Kitten runs from a source checkout. Build the dashboard once, then reload:</p>
  <pre>cd dashboard &amp;&amp; npm ci &amp;&amp; npm run build</pre>
  <p>The build writes to <code>chaos_kitten/server/static/</code>. Releases on PyPI and the
  Docker image ship with the dashboard included.</p>
  <p>Meanwhile the REST API works: try <a href="/api/v1/health">/api/v1/health</a>
  (other endpoints need the API token if the server was started with one).</p>
  <p class="muted">Chaos Kitten {__version__}</p>
</main>
</body>
</html>
"""


def _etag(path: Path) -> tuple[str, str]:
    info = path.stat()
    base = f"{info.st_mtime}-{info.st_size}".encode()
    digest = hashlib.md5(base, usedforsecurity=False).hexdigest()
    return f'"{digest}"', formatdate(info.st_mtime, usegmt=True)


def _safe_relative(path: str) -> str | None:
    """``path`` (URL path, already percent-decoded) as a safe relative file path, or ``None``."""
    rel = path.lstrip("/")
    if not rel:
        return None
    if any(c in rel for c in ("\\", "\x00", ":")):
        return None
    parts = rel.split("/")
    if any(part in ("", ".", "..") or part.startswith(".") for part in parts):
        return None
    return rel


class StaticSite:
    """Resolve and serve dashboard files from ``root`` (see the module docstring)."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    @property
    def index_file(self) -> Path:
        return self.root / "index.html"

    @property
    def built(self) -> bool:
        """Whether a built dashboard is present."""
        return self.index_file.is_file()

    def resolve(self, path: str) -> Path | None:
        """The file for URL ``path`` inside the static root, or ``None``."""
        rel = _safe_relative(path)
        if rel is None:
            return None
        candidate = self.root / rel
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            return None
        if not resolved.is_relative_to(self.root) or not resolved.is_file():
            return None
        return resolved

    def response(self, request: Request, path: str) -> Response:
        """The response for a GET/HEAD of ``path`` (anything outside ``/api``)."""
        rel = path.lstrip("/")
        if rel.startswith("assets/"):
            asset = self.resolve(path)
            if asset is None:
                return error_response(
                    404, f"No such dashboard asset: {path}", code="not_found"
                )
            return self._file(request, asset, IMMUTABLE)
        if rel and rel != "index.html":
            found = self.resolve(path)
            if found is not None:
                return self._file(request, found, REVALIDATE)
        if self.built:
            return self._file(
                request,
                self.index_file,
                REVALIDATE,
                media_type="text/html; charset=utf-8",
            )
        return HTMLResponse(
            MISSING_DASHBOARD_PAGE, headers={"Cache-Control": REVALIDATE}
        )

    def _file(
        self,
        request: Request,
        path: Path,
        cache_control: str,
        *,
        media_type: str | None = None,
    ) -> Response:
        try:
            etag, last_modified = _etag(path)
        except OSError:
            return error_response(404, "Not found.", code="not_found")
        headers = {
            "Cache-Control": cache_control,
            "ETag": etag,
            "Last-Modified": last_modified,
        }
        if_none_match = request.headers.get("if-none-match")
        if if_none_match and etag in {tag.strip() for tag in if_none_match.split(",")}:
            return Response(status_code=304, headers=headers)
        guessed = (
            media_type
            or mimetypes.guess_type(path.name)[0]
            or "application/octet-stream"
        )
        return FileResponse(path, media_type=guessed, headers=headers)


__all__ = ["IMMUTABLE", "MISSING_DASHBOARD_PAGE", "REVALIDATE", "StaticSite"]
