"""Spec ingestion: OpenAPI 2/3.0/3.1, Postman 2.x and GraphQL -> :class:`ApiSurface`.

MCP servers are not spec files: the discovery phase lists their tools live
(:mod:`chaos_kitten.http.mcp`) and maps them with :mod:`chaos_kitten.ingest.mcp`.

Entry point for the engine::

    surface = await load_api_surface(
        config.target.spec,
        fmt=config.target.spec_format,
        base_url=config.target.base_url,
        allow_remote_refs=config.target.allow_remote_refs,
        fetch=executor.fetch_text,          # scoped, rate-limited fetcher
        postman_environment=config.target.postman_environment,
    )

Everything here treats specs as hostile input: size caps, YAML alias-bomb
protection, no network access except through the injected ``fetch`` callable,
``$ref`` files confined to the spec directory, bounded recursion everywhere.
Parsing problems that do not prevent producing a surface are reported in
:attr:`ApiSurface.warnings`; fatal ones raise :class:`SpecError`.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.ingest.diff import (
    Change,
    ChangeKind,
    EndpointChange,
    SurfaceDiff,
    diff_surfaces,
)
from chaos_kitten.ingest.errors import SpecError, SpecNotFoundError, SpecTooLargeError
from chaos_kitten.ingest.examples import example_for_schema
from chaos_kitten.ingest.graphql import (
    GRAPHQL_INTROSPECTION_QUERY,
    parse_graphql_introspection,
    parse_graphql_sdl,
)
from chaos_kitten.ingest.loader import (
    DEFAULT_MAX_BYTES,
    decode_document,
    read_file_bytes,
    safe_load_document,
)
from chaos_kitten.ingest.mcp import (
    mcp_effective_text,
    mcp_message_text,
    mcp_surface,
    parse_mcp_messages,
    server_endpoint,
    tool_endpoints,
)
from chaos_kitten.ingest.openapi import parse_openapi
from chaos_kitten.ingest.postman import parse_postman
from chaos_kitten.ingest.refs import fetch_remote_documents
from chaos_kitten.ingest.sniff import SpecFormatHint, sniff_document
from chaos_kitten.models.surface import ApiSurface

log = logging.getLogger(__name__)

Fetch = Callable[[str], Awaitable[str]]


def _is_url(source: str) -> bool:
    parts = urlsplit(source)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


async def _fetch_text(url: str, fetch: Fetch | None, what: str) -> str:
    if fetch is None:
        raise SpecError(
            f"cannot download {what} from {url}: no fetcher configured",
            hint="Remote specs are downloaded through the scan's scoped HTTP client.",
        )
    try:
        text = await fetch(url)
    except ChaosKittenError:
        raise
    except Exception as exc:
        raise SpecError(
            f"could not download {what} from {url}: {type(exc).__name__}: {exc}"
        ) from exc
    if not isinstance(text, str):
        raise SpecError(
            f"fetcher returned {type(text).__name__} for {url}, expected text"
        )
    return text


async def _read_source(
    source: str, fetch: Fetch | None, what: str
) -> tuple[str, Path | None, str, str]:
    """Return ``(text, source_dir, source_url, display_name)``."""
    if _is_url(source):
        text = await _fetch_text(source, fetch, what)
        return (
            decode_document(text, max_bytes=DEFAULT_MAX_BYTES),
            None,
            source,
            urlsplit(source).path,
        )
    return await asyncio.to_thread(_read_local, source)


def _read_local(source: str) -> tuple[str, Path | None, str, str]:
    """Blocking part of :func:`_read_source` for local files (run in a thread)."""
    path = Path(source).expanduser()
    data = read_file_bytes(path, max_bytes=DEFAULT_MAX_BYTES)
    resolved = path.resolve()
    return (
        decode_document(data, max_bytes=DEFAULT_MAX_BYTES),
        resolved.parent,
        resolved.as_uri(),
        path.name,
    )


async def _load_environment(source: str, fetch: Fetch | None) -> dict[str, Any]:
    text, _, _, name = await _read_source(source, fetch, "Postman environment")
    return await asyncio.to_thread(safe_load_document, text, source=name)


async def load_api_surface(
    source: str,
    *,
    fmt: Literal["auto", "openapi", "postman", "graphql"] = "auto",
    base_url: str | None = None,
    allow_remote_refs: bool = False,
    fetch: Fetch | None = None,
    postman_environment: str | None = None,
    graphql_endpoint: str = "/graphql",
) -> ApiSurface:
    """Load a spec from a local path or an ``http(s)`` URL and normalize it.

    Args:
        source: Local file path or ``http(s)`` URL of the spec.
        fmt: ``auto`` detects the format from the content (``openapi``/
            ``swagger`` key, Postman ``info.schema``, GraphQL SDL or
            introspection JSON).
        base_url: The scan target; servers/basePath become target-relative
            ``Endpoint.base_path`` values.
        allow_remote_refs: Resolve ``$ref``s to other hosts (through ``fetch``).
        fetch: Async callable returning the body of a URL. It is the *only* way
            this function touches the network (the engine passes a scoped
            fetcher, so scope rules apply to spec and ``$ref`` downloads).
        postman_environment: Path or URL of a Postman environment export.
        graphql_endpoint: Path of the GraphQL endpoint for GraphQL specs.

    Raises:
        SpecError: when the spec cannot be read, parsed or recognized.
    """
    if not isinstance(source, str) or not source.strip():
        raise SpecError("no API spec given", hint="Set target.spec or pass --spec.")
    source = source.strip()
    text, source_dir, source_url, name = await _read_source(source, fetch, "spec")
    hint: SpecFormatHint = (
        fmt if fmt in ("auto", "openapi", "postman", "graphql") else "auto"
    )
    kind, payload = await asyncio.to_thread(
        sniff_document, text, filename=name, fmt=hint
    )
    log.debug("spec %s detected as %s", name, kind)

    extra_warnings: list[str] = []
    if kind == "openapi":
        remote_documents: dict[str, Any] | None = None
        if allow_remote_refs and fetch is not None:
            remote_documents, extra_warnings = await fetch_remote_documents(
                payload, fetch=fetch, source_dir=source_dir, source_url=source_url
            )
        elif allow_remote_refs:
            extra_warnings.append(
                "allow_remote_refs is on but no fetcher was given; remote $refs ignored"
            )
        surface = await asyncio.to_thread(
            parse_openapi,
            payload,
            source_dir=source_dir,
            base_url=base_url,
            source_url=source_url,
            remote_documents=remote_documents,
        )
    elif kind == "postman":
        environment = (
            await _load_environment(postman_environment, fetch)
            if postman_environment
            else None
        )
        surface = await asyncio.to_thread(
            parse_postman, payload, environment=environment, base_url=base_url
        )
    elif kind == "graphql-introspection":
        surface = await asyncio.to_thread(
            parse_graphql_introspection, payload, endpoint_path=graphql_endpoint
        )
    else:
        surface = await asyncio.to_thread(
            parse_graphql_sdl, payload, endpoint_path=graphql_endpoint
        )

    if extra_warnings:
        surface.warnings = [*extra_warnings, *surface.warnings]
    log.info(
        "loaded %s spec %s: %d endpoint(s), %d warning(s)",
        surface.spec_format,
        name,
        len(surface.endpoints),
        len(surface.warnings),
    )
    return surface


__all__ = [
    "GRAPHQL_INTROSPECTION_QUERY",
    "Change",
    "ChangeKind",
    "EndpointChange",
    "SpecError",
    "SpecNotFoundError",
    "SpecTooLargeError",
    "SurfaceDiff",
    "diff_surfaces",
    "example_for_schema",
    "load_api_surface",
    "mcp_effective_text",
    "mcp_message_text",
    "mcp_surface",
    "parse_graphql_introspection",
    "parse_graphql_sdl",
    "parse_mcp_messages",
    "parse_openapi",
    "parse_postman",
    "safe_load_document",
    "server_endpoint",
    "tool_endpoints",
]
