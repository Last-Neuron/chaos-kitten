"""JSON-Schema helpers shared by the ingesters, the example generator and the request builder.

All functions are pure and bounded: schemas come from untrusted specs, so
every recursive walk has a depth limit.
"""

from __future__ import annotations

from typing import Any, Final

from chaos_kitten.ingest.refs import (
    CIRCULAR_KEY,
    DISCRIMINATOR_VALUE_KEY,
    TRUNCATED_KEY,
    UNRESOLVED_KEY,
    is_marker,
)

_MAX_DEPTH: Final = 64

PARAM_CONTENT_TYPE_KEY: Final = "x-content-type"
"""Schema annotation of a parameter declared with ``content``: its media type
(the value is serialized as that media type, e.g. JSON text)."""
BODY_ENCODING_KEY: Final = "x-encoding"
"""Schema annotation of a form/multipart body: the OpenAPI Encoding Object map
(``{property: {style, explode, allowReserved, contentType}}``)."""
_SCALAR_TYPES: Final = ("string", "integer", "number", "boolean")
_JSON_TYPES: Final = frozenset(
    {"string", "integer", "number", "boolean", "object", "array", "null"}
)

# Swagger 2.0 parameter keywords that are valid JSON-Schema keywords as-is.
_SWAGGER_SCHEMA_KEYS: Final = (
    "type",
    "format",
    "items",
    "default",
    "maximum",
    "exclusiveMaximum",
    "minimum",
    "exclusiveMinimum",
    "maxLength",
    "minLength",
    "pattern",
    "maxItems",
    "minItems",
    "uniqueItems",
    "enum",
    "multipleOf",
)


def is_placeholder(schema: Any) -> bool:
    """True when ``schema`` is only a resolver marker (cycle/truncated/unresolved)."""
    if not is_marker(schema):
        return False
    meaningful = set(schema) - {
        CIRCULAR_KEY,
        TRUNCATED_KEY,
        UNRESOLVED_KEY,
        "description",
    }
    return not meaningful


def declared_types(schema: Any) -> list[str]:
    """The ``type`` keyword as a list (OAS 3.1 allows ``["string", "null"]``)."""
    if not isinstance(schema, dict):
        return []
    raw = schema.get("type")
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [t for t in raw if isinstance(t, str)]
    return []


def is_nullable(schema: Any) -> bool:
    """OAS 3.0 ``nullable``, Swagger ``x-nullable`` or a 3.1 ``"null"`` type."""
    if not isinstance(schema, dict):
        return False
    return (
        schema.get("nullable") is True
        or schema.get("x-nullable") is True
        or "null" in declared_types(schema)
    )


def primary_type(schema: Any) -> str | None:
    """Best guess of the (non-null) JSON type a schema describes, or ``None``."""
    if not isinstance(schema, dict):
        return None
    for t in declared_types(schema):
        if t != "null" and t in _JSON_TYPES:
            return t
    if declared_types(schema) == ["null"]:
        return "null"
    if "properties" in schema or "additionalProperties" in schema:
        return "object"
    if "items" in schema:
        return "array"
    if any(k in schema for k in ("minLength", "maxLength", "pattern", "format")):
        fmt = schema.get("format")
        if fmt in ("int32", "int64"):
            return "integer"
        if fmt in ("float", "double"):
            return "number"
        return "string"
    if any(k in schema for k in ("minimum", "maximum", "multipleOf")):
        return "number"
    for key in ("enum", "const", "example", "default"):
        value = schema.get(key)
        if key == "enum" and isinstance(value, list):
            value = next((v for v in value if v is not None), None)
        if value is not None:
            return json_type_of(value)
    return None


def json_type_of(value: Any) -> str:
    """JSON type name of a Python value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return "string"


def is_binary(schema: Any) -> bool:
    """True for file-like schemas (``format: binary/base64`` or Swagger ``type: file``)."""
    if not isinstance(schema, dict):
        return False
    return schema.get("format") in ("binary", "base64") or "file" in declared_types(
        schema
    )


# --------------------------------------------------------------------------- normalize


NormalizeCache = dict[int, tuple[Any, Any]]
"""Identity cache for :func:`normalize_schema`: ``id(input) -> (input, output)``."""


def normalize_schema(
    schema: Any, *, cache: NormalizeCache | None = None, _depth: int = 0
) -> Any:
    """Return a simplified copy of a (dereferenced) schema.

    * ``allOf`` branches are merged into one schema (properties united,
      ``required`` united, outer keywords win);
    * Swagger ``x-nullable`` becomes ``nullable``; ``type: file`` becomes
      ``type: string, format: binary``;
    * resolver markers inside ``allOf`` are dropped.

    Args:
        schema: The schema to normalize (not mutated).
        cache: Optional identity cache shared across calls. Dereferenced specs
            share sub-schemas between operations, so caching by identity
            normalizes each shared sub-schema once. Outputs are then shared
            too: treat them as read-only.
    """
    if not isinstance(schema, dict) or _depth > _MAX_DEPTH:
        return schema
    if cache is not None:
        hit = cache.get(id(schema))
        if hit is not None and hit[0] is schema:
            return hit[1]
    out: dict[str, Any] = {}
    for key, value in schema.items():
        if key in (
            "properties",
            "patternProperties",
            "$defs",
            "definitions",
        ) and isinstance(value, dict):
            out[key] = {
                k: normalize_schema(v, cache=cache, _depth=_depth + 1)
                for k, v in value.items()
            }
        elif key in ("items", "additionalProperties", "not", "contains") and isinstance(
            value, dict
        ):
            out[key] = normalize_schema(value, cache=cache, _depth=_depth + 1)
        elif key in ("oneOf", "anyOf", "prefixItems") and isinstance(value, list):
            out[key] = [
                normalize_schema(v, cache=cache, _depth=_depth + 1) for v in value
            ]
        else:
            out[key] = value
    if out.get("x-nullable") is True:
        out.setdefault("nullable", True)
    if out.get("type") == "file":
        out["type"] = "string"
        out.setdefault("format", "binary")
    all_of = out.pop("allOf", None)
    if isinstance(all_of, list):
        out = _merge_all_of(
            [
                normalize_schema(p, cache=cache, _depth=_depth + 1)
                for p in all_of
                if isinstance(p, dict)
            ],
            out,
        )
    if cache is not None:
        cache[id(schema)] = (schema, out)
    return out


def _merge_all_of(parts: list[dict[str, Any]], outer: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for part in [*parts, outer]:
        if is_placeholder(part):
            continue
        for key, value in part.items():
            if key == "properties" and isinstance(value, dict):
                merged.setdefault("properties", {})
                merged["properties"].update(value)
            elif key == "required" and isinstance(value, list):
                existing = merged.setdefault("required", [])
                existing.extend(v for v in value if v not in existing)
            elif part is outer or key not in merged:
                merged[key] = value
    if "properties" in merged and "type" not in merged:
        merged["type"] = "object"
    return merged


def object_properties(schema: Any) -> dict[str, Any]:
    """``properties`` of an object schema (``{}`` when absent or malformed)."""
    if isinstance(schema, dict):
        props = schema.get("properties")
        if isinstance(props, dict):
            return {str(k): v for k, v in props.items() if isinstance(v, dict)}
    return {}


def required_names(schema: Any) -> list[str]:
    """``required`` list of an object schema, coerced to strings."""
    if isinstance(schema, dict) and isinstance(schema.get("required"), list):
        return [str(r) for r in schema["required"] if isinstance(r, (str, int))]
    return []


def first_variant(schema: Any) -> Any:
    """For ``oneOf``/``anyOf`` schemas, the first branch that is not ``null``."""
    if not isinstance(schema, dict):
        return schema
    for key in ("oneOf", "anyOf"):
        branches = schema.get(key)
        if isinstance(branches, list):
            for branch in branches:
                if isinstance(branch, dict) and declared_types(branch) != ["null"]:
                    rest = {
                        k: v for k, v in schema.items() if k not in ("oneOf", "anyOf")
                    }
                    merged = normalize_schema(_merge_all_of([rest, branch], {}))
                    if isinstance(merged, dict) and DISCRIMINATOR_VALUE_KEY in branch:
                        # The chosen branch decides the discriminator value.
                        merged[DISCRIMINATOR_VALUE_KEY] = branch[
                            DISCRIMINATOR_VALUE_KEY
                        ]
                    return merged
    return schema


def schema_at(schema: Any, tokens: list[str]) -> Any:
    """Walk a schema along JSON-pointer ``tokens`` of an *instance* (best effort)."""
    node = schema
    for token in tokens:
        node = first_variant(node)
        if not isinstance(node, dict):
            return None
        props = object_properties(node)
        if token in props:
            node = props[token]
            continue
        items = node.get("items")
        if token.isdigit() and isinstance(items, dict):
            node = items
            continue
        additional = node.get("additionalProperties")
        if isinstance(additional, dict):
            node = additional
            continue
        return None
    return first_variant(node)


# --------------------------------------------------------------------------- swagger


def swagger_param_schema(param: dict[str, Any]) -> dict[str, Any]:
    """Convert a Swagger 2.0 non-body parameter's keywords into a JSON Schema."""
    schema: dict[str, Any] = {k: param[k] for k in _SWAGGER_SCHEMA_KEYS if k in param}
    if param.get("x-nullable") is True:
        schema["nullable"] = True
    if param.get("collectionFormat") is not None:
        schema["x-collection-format"] = param["collectionFormat"]
    if "example" in param:
        schema.setdefault("example", param["example"])
    if "x-example" in param:
        schema.setdefault("example", param["x-example"])
    if schema.get("type") == "file":
        schema["type"] = "string"
        schema["format"] = "binary"
    if isinstance(schema.get("items"), dict) and schema["items"].get("type") == "file":
        schema["items"] = {"type": "string", "format": "binary"}
    return schema


# --------------------------------------------------------------------------- infer


def infer_schema(
    value: Any, *, with_examples: bool = True, _depth: int = 0
) -> dict[str, Any]:
    """Infer a JSON Schema from an example value (used for Postman bodies)."""
    if _depth > _MAX_DEPTH:
        return {}
    if isinstance(value, dict):
        props = {
            str(k): infer_schema(v, with_examples=with_examples, _depth=_depth + 1)
            for k, v in value.items()
        }
        return {"type": "object", "properties": props, "required": list(props)}
    if isinstance(value, list):
        item = (
            infer_schema(value[0], with_examples=with_examples, _depth=_depth + 1)
            if value
            else {}
        )
        return {"type": "array", "items": item}
    schema: dict[str, Any] = {"type": json_type_of(value)}
    if value is None:
        schema = {"type": "string", "nullable": True}
    elif with_examples:
        schema["example"] = value
    return schema


__all__ = [
    "BODY_ENCODING_KEY",
    "DISCRIMINATOR_VALUE_KEY",
    "PARAM_CONTENT_TYPE_KEY",
    "NormalizeCache",
    "declared_types",
    "first_variant",
    "infer_schema",
    "is_binary",
    "is_nullable",
    "is_placeholder",
    "json_type_of",
    "normalize_schema",
    "object_properties",
    "primary_type",
    "required_names",
    "schema_at",
    "swagger_param_schema",
]
