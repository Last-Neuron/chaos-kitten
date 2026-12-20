"""Detect which kind of API description a document is."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any, Final, Literal

from chaos_kitten.ingest.errors import SpecError
from chaos_kitten.ingest.graphql import looks_like_sdl
from chaos_kitten.ingest.loader import DEFAULT_MAX_BYTES, load_document_any
from chaos_kitten.ingest.postman import is_postman_collection

SpecKind = Literal["openapi", "postman", "graphql-sdl", "graphql-introspection"]
SpecFormatHint = Literal["auto", "openapi", "postman", "graphql"]

_SDL_SUFFIXES: Final = frozenset({".graphql", ".gql", ".graphqls", ".sdl"})


def is_introspection(doc: Any) -> bool:
    """True for GraphQL introspection results (with or without the ``data`` envelope)."""
    if not isinstance(doc, dict):
        return False
    data = doc.get("data", doc)
    return isinstance(data, dict) and isinstance(data.get("__schema"), dict)


def sniff_document(
    text: str,
    *,
    filename: str | None = None,
    fmt: SpecFormatHint = "auto",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[SpecKind, Any]:
    """Parse ``text`` and decide what it is.

    Returns:
        ``(kind, payload)`` where payload is the parsed mapping, or the raw text
        for GraphQL SDL.

    Raises:
        SpecError: unparseable input or an undetectable format.
    """
    suffix = PurePosixPath(filename).suffix.lower() if filename else ""
    stripped = text.lstrip()
    if fmt == "graphql" or (fmt == "auto" and suffix in _SDL_SUFFIXES):
        if stripped.startswith("{"):
            doc = load_document_any(text, max_bytes=max_bytes, source=filename)
            if is_introspection(doc):
                return "graphql-introspection", doc
            raise SpecError(
                "JSON GraphQL schema must be an introspection result ('__schema')"
            )
        return "graphql-sdl", text

    try:
        doc = load_document_any(text, max_bytes=max_bytes, source=filename)
    except SpecError:
        if fmt == "auto" and looks_like_sdl(text):
            return "graphql-sdl", text
        raise
    if not isinstance(doc, dict):
        if fmt == "auto" and looks_like_sdl(text):
            return "graphql-sdl", text
        raise SpecError(
            f"spec must be a JSON/YAML object at the top level, got {type(doc).__name__}"
        )
    if fmt == "openapi":
        return "openapi", doc
    if fmt == "postman":
        return "postman", doc
    if "openapi" in doc or "swagger" in doc:
        return "openapi", doc
    if is_postman_collection(doc) or (
        isinstance(doc.get("item"), list) and "info" in doc
    ):
        return "postman", doc
    if is_introspection(doc):
        return "graphql-introspection", doc
    if isinstance(doc.get("paths"), dict):
        return "openapi", doc
    if fmt == "auto" and looks_like_sdl(text):
        # YAML happily parses "type Query { a: Int }" as a mapping.
        return "graphql-sdl", text
    raise SpecError(
        "could not detect the spec format (expected OpenAPI, Swagger, Postman or GraphQL)",
        hint="Set target.spec_format (or --spec-format) to openapi, postman or graphql.",
    )


__all__ = ["SpecFormatHint", "SpecKind", "is_introspection", "sniff_document"]
