"""Request-URL construction that preserves payload bytes.

The executor puts the request-target built here on the wire verbatim (through
httpcore's ``target`` request extension), so httpx cannot normalise
``/files/../../etc/passwd`` or re-encode payloads. Rules:

* ``{name}`` placeholders are substituted from ``path_params`` in one pass and
  percent-encoded with ``safe=""`` (``../x`` → ``..%2Fx``). With
  ``raw_params=True`` slashes and dots are kept (path-traversal in the path).
  A placeholder without a value is an error (never ``/users/%7Bid%7D``).
* Relative paths are appended to the base URL's path prefix
  (``https://h/v1`` + ``/users`` → ``/v1/users``); a path starting with ``//``
  stays a *path*, never an authority.
* A query string already present in the path is kept, and ``query`` pairs are
  appended — never dropped. Keys and values are percent-encoded with
  ``safe=""`` so a standard decoder yields the payload byte-for-byte
  (``%2e%2e%2f`` arrives as ``%2e%2e%2f``).
* Absolute ``http(s)://`` paths are supported (the caller scope-checks them);
  userinfo and fragments are dropped.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote_plus

import httpx

from chaos_kitten.http.scope import origin_of

_PATH_SAFE = "/:@!$&'()*+,;=-._~%"
_QUERY_SAFE = "/?:@!$&'()*+,;=-._~%"
_ABSOLUTE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")
_SPLIT_ABSOLUTE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*://[^/?#]*)(.*)$", re.S)
_PLACEHOLDER = re.compile(r"\{([^{}/]+)\}")
_MAX_LOCATION = 8192


class UrlBuildError(ValueError):
    """The request URL cannot be built (missing path parameter, bad URL, …)."""


def encode_component(value: object) -> str:
    """Percent-encode a query/path component so it decodes to exactly ``value``."""
    return quote(str(value), safe="", errors="surrogatepass")


def encode_pairs(pairs: Iterable[tuple[str, str]]) -> str:
    return "&".join(f"{encode_component(k)}={encode_component(v)}" for k, v in pairs)


def is_absolute(path: str) -> bool:
    return bool(_ABSOLUTE.match(path))


def render_path(template: str, params: Mapping[str, str], *, raw: bool = False) -> str:
    """Substitute ``{name}`` placeholders; raises :class:`UrlBuildError` if one is missing."""

    def sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in params:
            raise UrlBuildError(f"missing value for path parameter {name!r}")
        value = str(params[name])
        return quote(value, safe=_PATH_SAFE if raw else "", errors="surrogatepass")

    return _PLACEHOLDER.sub(sub, template)


@dataclass(frozen=True)
class BuiltUrl:
    """A request URL split into the connection origin and the raw target."""

    origin_url: httpx.URL  # scheme://host[:port]/ (no userinfo)
    path: str  # raw, percent-encoded path; never empty
    query: str | None = None  # raw query without '?'; None when absent

    @property
    def target(self) -> bytes:
        """The exact request-target sent on the wire."""
        return (self.path + ("" if self.query is None else "?" + self.query)).encode(
            "ascii"
        )

    @property
    def url(self) -> httpx.URL:
        """An :class:`httpx.URL` for this request (httpx may normalise its path)."""
        return self.origin_url.copy_with(raw_path=self.target)

    @property
    def origin(self) -> str:
        """``scheme://host:port`` (rate-limit and same-origin key)."""
        return origin_of(self.origin_url)

    @property
    def display(self) -> str:
        """Human-readable URL exactly as requested (used in records and logs)."""
        return str(self.origin_url).rstrip("/") + self.target.decode("ascii")

    def with_query(self, pairs: Iterable[tuple[str, str]]) -> BuiltUrl:
        """Append encoded ``pairs`` to the query (existing parameters are kept)."""
        extra = encode_pairs(pairs)
        if not extra:
            return self
        query = extra if not self.query else f"{self.query}&{extra}"
        return replace(self, query=query)

    def without_query_params(self, names: Iterable[str]) -> BuiltUrl:
        """Drop query parameters named ``names`` (case-insensitive, decoded)."""
        wanted = {n.lower() for n in names if n}
        if not self.query or not wanted:
            return self
        kept = [
            part
            for part in self.query.split("&")
            if unquote_plus(part.split("=", 1)[0]).lower() not in wanted
        ]
        if len(kept) == len(self.query.split("&")):
            return self
        return replace(self, query="&".join(kept) if kept else None)

    def with_raw_query_suffix(self, suffix: str) -> str:
        """``display`` with an already-formatted query suffix appended (for records)."""
        if not suffix:
            return self.display
        if self.query is None:
            sep = "?"
        elif self.query == "":
            sep = ""
        else:
            sep = "&"
        return f"{self.display}{sep}{suffix}"


def _origin(url_text: str) -> httpx.URL:
    try:
        url = httpx.URL(url_text)
        return url.copy_with(userinfo=b"", raw_path=b"/", fragment=None)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise UrlBuildError(f"invalid URL {url_text!r}: {exc}") from exc


def _quote_path(path: str) -> str:
    quoted = quote(path, safe=_PATH_SAFE, errors="surrogatepass")
    return quoted if quoted.startswith("/") else "/" + quoted


def build_url(
    base_url: str,
    path: str,
    path_params: Mapping[str, str] | None = None,
    query: Iterable[tuple[str, str]] = (),
    *,
    raw_params: bool = False,
) -> BuiltUrl:
    """Build the URL for ``path`` relative to ``base_url`` (see module docstring)."""
    rendered = render_path(path, path_params or {}, raw=raw_params)
    if is_absolute(rendered):
        match = _SPLIT_ABSOLUTE.match(rendered)
        if match is None:  # pragma: no cover - _ABSOLUTE guarantees a match
            raise UrlBuildError(f"invalid URL {rendered!r}")
        origin = _origin(match.group(1) + "/")
        rest = match.group(2).split("#", 1)[0]
        path_part, sep, raw_query = rest.partition("?")
        full_path = path_part or "/"
    else:
        base = _origin(base_url)
        try:
            base_path = httpx.URL(base_url).raw_path.decode("ascii").split("?", 1)[0]
        except (
            httpx.InvalidURL,
            ValueError,
        ) as exc:  # pragma: no cover - checked by _origin
            raise UrlBuildError(f"invalid base URL {base_url!r}") from exc
        origin = base
        path_part, sep, raw_query = rendered.partition("?")
        if path_part and not path_part.startswith("/"):
            path_part = "/" + path_part
        full_path = base_path.rstrip("/") + path_part or "/"
    built = BuiltUrl(
        origin_url=origin,
        path=_quote_path(full_path),
        query=(
            quote(raw_query, safe=_QUERY_SAFE, errors="surrogatepass") if sep else None
        ),
    )
    return built.with_query(query)


def resolve_location(current: BuiltUrl, location: str) -> httpx.URL:
    """Resolve a (hostile) ``Location`` header against ``current`` (RFC 3986)."""
    loc = location.strip()
    if not loc or len(loc) > _MAX_LOCATION or any(c in loc for c in "\r\n\x00"):
        raise UrlBuildError("invalid Location header")
    try:
        joined = current.url.join(loc)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise UrlBuildError(f"invalid Location header: {exc}") from exc
    return joined.copy_with(fragment=None) if joined.fragment else joined


def from_httpx_url(url: httpx.URL) -> BuiltUrl:
    """Convert a resolved (redirect) URL into a :class:`BuiltUrl`."""
    try:
        origin = url.copy_with(userinfo=b"", raw_path=b"/", fragment=None)
    except (httpx.InvalidURL, ValueError, TypeError) as exc:
        raise UrlBuildError(f"invalid URL {url!r}") from exc
    raw = url.raw_path.decode("ascii")
    path, sep, query = raw.partition("?")
    return BuiltUrl(origin_url=origin, path=path or "/", query=query if sep else None)


__all__ = [
    "BuiltUrl",
    "UrlBuildError",
    "build_url",
    "encode_component",
    "encode_pairs",
    "from_httpx_url",
    "is_absolute",
    "render_path",
    "resolve_location",
]
