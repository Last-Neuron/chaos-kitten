"""Spec downloads and previews for the dashboard's "new scan" form.

:class:`SpecFetcher` downloads a spec URL the user typed, with strict limits:

* ``http``/``https`` only; cloud metadata and link-local addresses are
  refused, whether named literally or reached through a host name that
  resolves to one: every connection (each redirect hop included) is pinned to
  an address vetted at connect time (:mod:`chaos_kitten.http.pinning`), so DNS
  rebinding cannot slip past the check. Loopback and private addresses stay
  allowed (local APIs);
* redirects are followed by hand (at most 5) and only to the **same host**
  (and never from ``https`` down to ``http``);
* a total timeout and a hard size cap (10 MiB), enforced while streaming;
* no cookies, no proxy/``.netrc`` environment. Credentials in the URL's
  userinfo (``https://user:password@host/openapi.json``) are sent as HTTP
  Basic credentials to that origin only, and never shown in a message.

:func:`preview_spec` turns spec text or a URL into the
:class:`~chaos_kitten.server.schemas.SpecPreview` the form shows, through the
regular ingestion code (:func:`chaos_kitten.ingest.load_api_surface`). With
neither, it probes the target's well-known spec locations exactly like a scan
without a spec does (:func:`discover_spec`), so the form can show what the
scan will find.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Final
from urllib.parse import urljoin

import httpx

from chaos_kitten._version import __version__
from chaos_kitten.engine.phases.discovery import (
    WELL_KNOWN_SPEC_PATHS,
    candidate_spec_urls,
)
from chaos_kitten.exceptions import ChaosKittenError, SpecError
from chaos_kitten.http.pinning import PinnedTransport, Resolver, blocked_reason
from chaos_kitten.http.scope import is_metadata_host, same_origin
from chaos_kitten.ingest import load_api_surface
from chaos_kitten.ingest.loader import DEFAULT_MAX_BYTES, decode_document
from chaos_kitten.ingest.sniff import SpecKind, sniff_document
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.surface import ApiSurface, Endpoint, McpTool
from chaos_kitten.planning.requests import mcp_may_change_state
from chaos_kitten.server.mcp_targets import McpPreview
from chaos_kitten.server.schemas import (
    PreviewEndpoint,
    PreviewMcp,
    PreviewParameter,
    SpecFormatName,
    SpecPreview,
)
from chaos_kitten.url_credentials import (
    mask_url_credentials,
    strip_url_credentials,
    url_credentials,
)

MAX_REDIRECTS: Final = 5
_REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})
_ACCEPT: Final = (
    "application/json, application/yaml;q=0.9, application/x-yaml;q=0.9, "
    "text/yaml;q=0.9, application/graphql;q=0.8, text/plain;q=0.8, */*;q=0.5"
)


class SpecFetcher:
    """Download spec documents with the limits listed in the module docstring.

    Args:
        timeout: seconds for the whole download (all redirects included).
        max_bytes: largest accepted body.
        transport: custom ``httpx`` transport (tests; replaces the pinned one).
        resolver: name resolution of the pinned transport (tests).
    """

    def __init__(
        self,
        *,
        timeout: float = 10.0,
        max_bytes: int = DEFAULT_MAX_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
        resolver: Resolver | None = None,
    ) -> None:
        self.timeout = timeout
        self.max_bytes = max_bytes
        self._transport = transport
        self._resolver = resolver

    @staticmethod
    def _check_url(url: str) -> httpx.URL:
        shown = mask_url_credentials(url)
        try:
            parsed = httpx.URL(url)
        except (httpx.InvalidURL, ValueError) as exc:
            raise SpecError(
                mask_url_credentials(f"invalid spec URL {shown!r}: {exc}")
            ) from exc
        if parsed.scheme not in ("http", "https") or not parsed.host:
            raise SpecError(
                f"the spec URL must be an absolute http(s) URL, got {shown!r}"
            )
        if is_metadata_host(parsed.host):
            raise SpecError(
                f"refusing to fetch a cloud metadata address ({parsed.host})"
            )
        return parsed

    async def fetch(self, url: str) -> str:
        """Download ``url`` and return its text.

        Raises:
            SpecError: invalid or refused URL, network failure, non-2xx status,
                oversized body or a redirect to another host.
        """
        try:
            return await asyncio.wait_for(self._fetch(url), timeout=self.timeout)
        except asyncio.TimeoutError as exc:
            raise SpecError(
                f"downloading the spec from {mask_url_credentials(url)} took longer "
                f"than {self.timeout:g} s"
            ) from exc

    def _client_transport(self) -> httpx.AsyncBaseTransport:
        if self._transport is not None:
            return self._transport
        return PinnedTransport(resolver=self._resolver)

    async def _fetch(self, url: str) -> str:
        current = self._check_url(url)
        first = current
        timeout = httpx.Timeout(self.timeout, connect=min(5.0, self.timeout))
        async with httpx.AsyncClient(
            transport=self._client_transport(),
            follow_redirects=False,
            timeout=timeout,
            trust_env=False,
            headers={"Accept": _ACCEPT, "User-Agent": f"chaos-kitten/{__version__}"},
        ) as client:
            for _ in range(MAX_REDIRECTS + 1):
                try:
                    async with client.stream("GET", current) as response:
                        if response.status_code in _REDIRECT_STATUSES:
                            current = self._redirect_target(current, response, first)
                            continue
                        if not 200 <= response.status_code < 300:
                            raise SpecError(
                                f"the spec URL answered HTTP {response.status_code} "
                                f"{response.reason_phrase}".rstrip()
                            )
                        data = await self._read_capped(response)
                except httpx.HTTPError as exc:
                    blocked = blocked_reason(exc)
                    if blocked is not None:
                        raise SpecError(blocked) from exc
                    raise SpecError(
                        mask_url_credentials(
                            f"could not download the spec from {current}: "
                            f"{type(exc).__name__}: {exc}"
                        )
                    ) from exc
                return decode_document(data, max_bytes=self.max_bytes)
        raise SpecError(
            "too many redirects while downloading the spec from "
            f"{mask_url_credentials(url)}"
        )

    def _redirect_target(
        self, current: httpx.URL, response: httpx.Response, first: httpx.URL
    ) -> httpx.URL:
        location = response.headers.get("location")
        if not location:
            raise SpecError(
                "the spec URL answered a redirect without a Location "
                f"({mask_url_credentials(str(current))})"
            )
        target = self._check_url(urljoin(str(current), location))
        if target.host != first.host:
            raise SpecError(
                f"the spec URL redirects to another host ({target.host}); refusing to follow",
                hint="Use the final URL of the spec directly.",
            )
        if current.scheme == "https" and target.scheme != "https":
            raise SpecError(
                "the spec URL redirects from https to http; refusing to follow"
            )
        if not same_origin(target, first):
            if target.userinfo:  # credentials only ever go to the URL's origin
                target = target.copy_with(userinfo=b"")
        elif first.userinfo and not target.userinfo:
            target = target.copy_with(userinfo=first.userinfo)
        return target

    async def _read_capped(self, response: httpx.Response) -> bytes:
        declared = response.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            raise SpecError(self._too_large_message())
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > self.max_bytes:
                raise SpecError(self._too_large_message())
            chunks.append(chunk)
        return b"".join(chunks)

    def _too_large_message(self) -> str:
        return f"the spec is larger than {self.max_bytes // (1024 * 1024)} MiB"


# --------------------------------------------------------------- spec content


def sniff_spec_kind(text: str, fmt: SpecFormatName = "auto") -> SpecKind:
    """Parse ``text`` just enough to know its kind (blocking; run in a thread).

    Raises:
        SpecError: not a recognisable spec.
    """
    kind, _ = sniff_document(text, fmt=fmt)
    return kind


def spec_file_name(kind: SpecKind, text: str) -> str:
    """File name for an uploaded spec, with an extension matching its kind."""
    if kind == "graphql-sdl":
        return "spec.graphql"
    return "spec.json" if text.lstrip().startswith(("{", "[")) else "spec.yaml"


def write_private_file(path: Path, text: str) -> None:
    """Create ``path`` (mode ``0600``, must not exist) and write ``text`` to it."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _mcp_arguments(tool: McpTool) -> list[PreviewParameter]:
    """The top-level ``inputSchema`` properties of an MCP tool, as body parameters."""
    schema = tool.input_schema
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    required = schema.get("required")
    needed = (
        {r for r in required if isinstance(r, str)}
        if isinstance(required, list)
        else set()
    )
    return [
        PreviewParameter(
            name=name, location=ParamLocation.BODY, required=name in needed
        )
        for name in list(properties)[:50]
        if isinstance(name, str)
    ]


def _preview_mcp(tool: McpTool) -> PreviewMcp:
    if tool.kind == "server":
        info = tool.server_info
        label = " ".join(
            v for v in (info.get("title") or info.get("name"), info.get("version")) if v
        )
        return PreviewMcp(
            endpoint=tool.endpoint,
            kind="server",
            server=label or None,
            protocol_version=tool.protocol_version,
        )
    return PreviewMcp(
        endpoint=tool.endpoint,
        kind="tool",
        tool=tool.name,
        title=tool.title,
        read_only=tool.read_only_hint and not tool.destructive_hint,
        may_change_state=mcp_may_change_state(tool),
    )


def _preview_endpoint(ep: Endpoint) -> PreviewEndpoint:
    if ep.mcp is not None:
        parameters = _mcp_arguments(ep.mcp) if ep.mcp.kind == "tool" else []
        mcp: PreviewMcp | None = _preview_mcp(ep.mcp)
    else:
        parameters = [
            PreviewParameter(name=p.name, location=p.location, required=p.required)
            for p in ep.parameters
        ]
        mcp = None
    return PreviewEndpoint(
        key=ep.key,
        method=ep.method,
        path=ep.path,
        summary=ep.summary,
        requires_auth=ep.requires_auth,
        parameters=parameters,
        mcp=mcp,
    )


def build_preview(surface: ApiSurface) -> SpecPreview:
    """The form-friendly summary of an :class:`ApiSurface` (URL credentials masked)."""
    return SpecPreview(
        title=surface.title,
        version=surface.version,
        spec_format=surface.spec_format,
        servers=[mask_url_credentials(server) for server in surface.servers],
        endpoints=[_preview_endpoint(ep) for ep in surface.endpoints],
        warnings=[mask_url_credentials(warning) for warning in surface.warnings],
    )


def _bare(url: str | None) -> str | None:
    return strip_url_credentials(url) if url else url


def _fetch_with_credentials(
    fetch: Callable[[str], Awaitable[str]], urls: list[str]
) -> Callable[[str], Awaitable[str]]:
    """``fetch`` that, asked for one of ``urls`` without its credentials,
    downloads the URL with them.

    The ingestion code is only given bare URLs, so the ``servers`` it resolves
    against them (a relative server, a Swagger spec without ``host``) and its
    messages never carry a password; the credentials reach the fetcher alone,
    which sends them to that URL's origin only.
    """
    known = {strip_url_credentials(url): url for url in urls if url_credentials(url)}
    if not known:
        return fetch

    async def fetch_url(url: str) -> str:
        return await fetch(known.get(url, url))

    return fetch_url


async def discover_spec(
    base_url: str, *, fetcher: SpecFetcher, deadline: float | None = None
) -> tuple[str, ApiSurface]:
    """Find a spec at the target's well-known locations, as a scan without a spec does.

    The candidates are :func:`~chaos_kitten.engine.phases.discovery.candidate_spec_urls`
    (``/openapi.json``, ``/openapi.yaml``, ``/swagger.json`` … below the base
    URL, then below its origin); the first that parses into at least one
    endpoint wins. ``deadline`` (seconds, default twice the fetcher timeout)
    bounds the whole search, so a target that hangs cannot hold the request.

    Returns:
        ``(spec URL, surface)``.

    Raises:
        SpecError: nothing usable was found (in time).
    """
    budget = deadline if deadline is not None else 2 * fetcher.timeout
    tried: list[str] = []
    candidates = candidate_spec_urls(base_url)
    fetch = _fetch_with_credentials(fetcher.fetch, candidates)

    async def probe() -> tuple[str, ApiSurface] | None:
        for url in candidates:
            tried.append(url)
            try:
                surface = await load_api_surface(
                    strip_url_credentials(url),
                    fmt="auto",
                    base_url=_bare(base_url),
                    allow_remote_refs=False,
                    fetch=fetch,
                )
            except ChaosKittenError:
                continue
            if surface.endpoints:
                return url, surface
        return None

    try:
        found = await asyncio.wait_for(probe(), timeout=budget)
    except asyncio.TimeoutError as exc:
        raise SpecError(
            mask_url_credentials(
                f"looking for a spec on {base_url} took longer than {budget:g} s "
                f"(last tried {tried[-1] if tried else base_url})"
            ),
            hint="Enter the spec URL, or upload or paste the spec.",
        ) from exc
    if found is None:
        places = ", ".join(WELL_KNOWN_SPEC_PATHS)
        raise SpecError(
            mask_url_credentials(
                f"no API specification found on {base_url} (tried {places})"
            ),
            hint="Enter the spec URL, or upload or paste the spec.",
        )
    return found


async def preview_spec(
    *,
    spec_content: str | None,
    spec_url: str | None,
    base_url: str | None,
    fmt: SpecFormatName = "auto",
    fetcher: SpecFetcher,
    mcp: McpPreview | None = None,
) -> SpecPreview:
    """Load a spec from text, a URL, or the target's well-known locations; summarise it.

    Inline text is parsed from a private temporary directory, so ``$ref``s to
    local files cannot reach anything else on disk; remote ``$ref``s are never
    resolved for a preview. With only ``base_url``, the spec is discovered
    (:func:`discover_spec`) and :attr:`SpecPreview.source` names where.

    With ``mcp``, the MCP servers' tools are listed live and added to the
    spec's endpoints; without a spec it is an MCP-only preview and nothing
    is probed, exactly like a scan with ``target.mcp_endpoints`` and no spec.

    Raises:
        SpecError: the spec cannot be fetched, parsed, recognised or found,
            or (MCP-only) no MCP endpoint could be listed.
    """
    source: str | None = None
    if spec_content is None and spec_url is None and mcp is not None:
        return build_preview(await mcp.surface())
    if spec_content is not None:
        surface = await _surface_from_text(
            spec_content, base_url=_bare(base_url), fmt=fmt
        )
    elif spec_url is not None:
        surface = await load_api_surface(
            strip_url_credentials(spec_url.strip()),
            fmt=fmt,
            base_url=_bare(base_url),
            allow_remote_refs=False,
            fetch=_fetch_with_credentials(fetcher.fetch, [spec_url.strip()]),
        )
        source = spec_url
    elif base_url is not None:
        source, surface = await discover_spec(base_url, fetcher=fetcher)
    else:  # pragma: no cover - the route validates this
        raise SpecError("give spec_content, spec_url or base_url")
    if mcp is not None:
        await mcp.merge_into(surface)
    preview = build_preview(surface)
    preview.source = mask_url_credentials(source) if source else source
    return preview


async def _surface_from_text(
    text: str, *, base_url: str | None, fmt: SpecFormatName
) -> ApiSurface:
    kind = await asyncio.to_thread(sniff_spec_kind, text, fmt)
    tmp = await asyncio.to_thread(tempfile.mkdtemp, prefix="chaos-kitten-preview-")
    path = Path(tmp) / spec_file_name(kind, text)
    try:
        await asyncio.to_thread(write_private_file, path, text)
        return await load_api_surface(
            str(path), fmt=fmt, base_url=base_url, allow_remote_refs=False
        )
    finally:
        await asyncio.to_thread(_remove_tree, Path(tmp))


def _remove_tree(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def spec_error_message(exc: ChaosKittenError) -> str:
    """``message (hint)`` for showing a spec problem next to a form field."""
    message = exc.message or type(exc).__name__
    return f"{message} ({exc.hint})" if exc.hint else message


__all__ = [
    "MAX_REDIRECTS",
    "SpecFetcher",
    "build_preview",
    "discover_spec",
    "preview_spec",
    "sniff_spec_kind",
    "spec_error_message",
    "spec_file_name",
    "write_private_file",
]
