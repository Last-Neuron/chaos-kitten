"""Server URL handling: variable substitution, relative URLs and base paths.

The scan target configured by the user always wins for *where* requests go
(scheme, host and port). A spec's ``servers`` / ``basePath`` only contribute
the path prefix (``/v1``) that must precede every operation path, expressed
relative to the target so prefixes are never doubled
(target ``https://host/v1`` + server ``/v1`` -> prefix ``""``).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from typing import Any, Final
from urllib.parse import unquote, urljoin, urlsplit

_VAR = re.compile(r"\{([^{}]*)\}")
_SLASHES = re.compile(r"/{2,}")
_MAX_URL: Final = 2048

Warn = Callable[[str], None]


def _is_absolute(url: str) -> bool:
    parts = urlsplit(url)
    return bool(parts.scheme and parts.netloc)


def substitute_variables(url: str, variables: Any, warn: Warn) -> str:
    """Replace ``{name}`` with the variable's ``default`` (or first ``enum`` value)."""
    variables = variables if isinstance(variables, dict) else {}

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        spec = variables.get(name)
        if isinstance(spec, dict):
            if spec.get("default") is not None:
                return str(spec["default"])
            enum = spec.get("enum")
            if isinstance(enum, list) and enum:
                warn(f"server variable {name!r} has no default; using {enum[0]!r}")
                return str(enum[0])
        warn(f"server variable {name!r} in {url!r} is undefined; removed it")
        return ""

    return _VAR.sub(replace, url)


def normalize_path(path: str) -> str:
    """``""``, ``/``, ``v1/`` -> ``""``, ``""``, ``/v1`` (no trailing slash).

    RFC 3986 dot segments are removed and ``..`` is clamped at the root, so
    relative server URLs such as ``./``, ``./api/v2`` and ``../v1`` give
    ``""``, ``/api/v2`` and ``/v1`` (the executor sends request targets
    verbatim: a literal ``/./`` would reach, and confuse, the server).
    """
    segments: list[str] = []
    for segment in _SLASHES.sub("/", path.strip()).split("/"):
        decoded = unquote(segment)
        if segment == "" or decoded == ".":
            continue
        if decoded == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    return "/" + "/".join(segments) if segments else ""


def server_path(server_url: str) -> str:
    """Path component of an absolute or relative server URL, normalized."""
    if _is_absolute(server_url):
        return normalize_path(urlsplit(server_url).path)
    return normalize_path(urlsplit(server_url).path or server_url)


def resolve_server_url(
    url: str, *, base_url: str | None, source_url: str | None
) -> str:
    """Make a (possibly relative) server URL absolute when a reference is known.

    Relative server URLs are resolved against the scan target (``base_url``)
    first, keeping the target's own path as a mount point, then against the
    spec's location (``source_url``, as OpenAPI specifies). Without either the
    normalized relative path is returned (``"/"`` for the root).
    """
    url = url.strip()[:_MAX_URL]
    if _is_absolute(url):
        return url.rstrip("/")
    if base_url and _is_absolute(base_url):
        return base_url.rstrip("/") + base_path_for(url, base_url)
    if (
        source_url
        and _is_absolute(source_url)
        and urlsplit(source_url).scheme in ("http", "https")
    ):
        return urljoin(source_url, url).rstrip("/")
    return server_path(url) or "/"


def base_path_for(server_url: str | None, target_base_url: str | None) -> str:
    """Prefix to put before operation paths, relative to the scan target.

    ``server_url`` may be absolute or relative. The target's own path is
    subtracted so ``https://host/api`` + server ``/api/v1`` gives ``/v1`` and
    ``https://host/v1`` + server ``/v1`` gives ``""``.
    """
    if not server_url:
        return ""
    spath = server_path(server_url)
    if not spath or not target_base_url:
        return spath
    tpath = normalize_path(urlsplit(target_base_url).path)
    if not tpath:
        return spath
    if tpath == spath or tpath.endswith(spath):
        return ""
    if spath.startswith(tpath + "/"):
        return spath[len(tpath) :]
    return spath


def pick_server(servers: Sequence[str], target_base_url: str | None) -> str | None:
    """Choose the server describing the target: same host if possible, else the first."""
    if not servers:
        return None
    if target_base_url:
        host = urlsplit(target_base_url).hostname
        for server in servers:
            if _is_absolute(server) and urlsplit(server).hostname == host:
                return server
    return servers[0]


def swagger_servers(
    doc: dict[str, Any], *, base_url: str | None, warn: Warn
) -> list[str]:
    """Servers of a Swagger 2.0 document (``schemes`` x ``host`` + ``basePath``)."""
    host = doc.get("host")
    base_path = doc.get("basePath")
    base_path = normalize_path(base_path) if isinstance(base_path, str) else ""
    raw_schemes = doc.get("schemes")
    schemes = (
        [
            s.lower()
            for s in raw_schemes
            if isinstance(s, str) and s.lower() in ("http", "https")
        ]
        if isinstance(raw_schemes, list)
        else []
    )
    if isinstance(host, str) and host.strip() and "/" not in host:
        if not schemes:
            target_scheme = urlsplit(base_url).scheme if base_url else ""
            schemes = (
                [target_scheme] if target_scheme in ("http", "https") else ["https"]
            )
        schemes.sort(key=lambda s: s != "https")
        return [f"{scheme}://{host.strip()}{base_path}" for scheme in schemes]
    if host is not None:
        warn(f"ignoring invalid Swagger host {str(host)[:80]!r}")
    if base_url:
        warn("Swagger spec has no 'host'; using the scan target")
        return [
            resolve_server_url(base_path or "/", base_url=base_url, source_url=None)
        ]
    return [base_path or "/"]


__all__ = [
    "base_path_for",
    "normalize_path",
    "pick_server",
    "resolve_server_url",
    "server_path",
    "substitute_variables",
    "swagger_servers",
]
