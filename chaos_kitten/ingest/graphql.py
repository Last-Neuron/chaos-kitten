"""GraphQL (SDL or introspection JSON) -> :class:`~chaos_kitten.models.ApiSurface`.

Every root field of the ``Query`` and ``Mutation`` types becomes one endpoint
(``POST <endpoint_path>``) carrying a :class:`GraphQLOperation` with:

* an executable document using variables for every argument, e.g.
  ``query User($id: ID!) { user(id: $id) { id name } }``;
* a minimal, depth-limited selection set of scalar fields (objects nested at
  most two levels, fields with required arguments skipped, ``__typename``
  for unions or when nothing else is selectable);
* a JSON Schema for the variables (input objects expanded, enums listed,
  argument defaults kept as ``default``, ``required`` = non-null without a
  default).

Names from the schema are untrusted: anything that is not a valid GraphQL name
is skipped, so a hostile schema cannot inject text into generated documents.
Subscriptions are reported in warnings but not turned into endpoints (they
need a WebSocket transport).
"""

from __future__ import annotations

import re
from typing import Any, Final

from chaos_kitten.ingest.errors import SpecError
from chaos_kitten.ingest.loader import DEFAULT_MAX_BYTES
from chaos_kitten.models.surface import ApiSurface, Endpoint, GraphQLOperation

GRAPHQL_INTROSPECTION_QUERY: Final = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { ...FullType }
    directives {
      name
      description
      locations
      args { ...InputValue }
    }
  }
}

fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args { ...InputValue }
    type { ...TypeRef }
    isDeprecated
    deprecationReason
  }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes { ...TypeRef }
}

fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
      }
    }
  }
}
""".strip()
"""The standard full introspection query (send as ``{"query": ...}``)."""

_NAME: Final = re.compile(r"^[_A-Za-z][_0-9A-Za-z]{0,127}$")
_MAX_FIELDS: Final = 2_000
_MAX_SELECTION_DEPTH: Final = 2
_MAX_SELECTED: Final = 12
_MAX_INPUT_DEPTH: Final = 6
_MAX_WRAP: Final = 10
_MAX_TEXT: Final = 2_000

_SCALARS: Final[dict[str, dict[str, Any]]] = {
    "Int": {"type": "integer", "format": "int32"},
    "Float": {"type": "number"},
    "String": {"type": "string"},
    "Boolean": {"type": "boolean"},
    "ID": {"type": "string", "x-graphql-id": True},
    "Long": {"type": "integer", "format": "int64"},
    "BigInt": {"type": "integer", "format": "int64"},
    "DateTime": {"type": "string", "format": "date-time"},
    "Date": {"type": "string", "format": "date"},
    "Time": {"type": "string", "format": "time"},
    "Email": {"type": "string", "format": "email"},
    "EmailAddress": {"type": "string", "format": "email"},
    "URL": {"type": "string", "format": "uri"},
    "URI": {"type": "string", "format": "uri"},
    "UUID": {"type": "string", "format": "uuid"},
    "JSON": {"type": "object"},
}


_MAX_DEFAULT: Final = 2_000


def _default_value(raw: Any) -> Any:
    """Decode an introspection ``defaultValue`` (a GraphQL literal) to JSON, or ``_NO_DEFAULT``."""
    if not isinstance(raw, str) or not raw.strip() or len(raw) > _MAX_DEFAULT:
        return _NO_DEFAULT
    from graphql import GraphQLError, Undefined, parse_value, value_from_ast_untyped

    try:
        value = value_from_ast_untyped(parse_value(raw, max_tokens=500))
    except (GraphQLError, RecursionError, TypeError, ValueError):
        return _NO_DEFAULT
    return _NO_DEFAULT if value is Undefined else value


_NO_DEFAULT: Final = object()


def _list(value: Any) -> list[Any]:
    """``value`` when it is a list, else ``[]`` (introspection JSON is untrusted)."""
    return value if isinstance(value, list) else []


def _valid(name: Any) -> bool:
    return isinstance(name, str) and bool(_NAME.match(name))


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return value.strip()[:_MAX_TEXT] or None


class _TypeRef:
    """An unwrapped GraphQL type reference."""

    def __init__(self, raw: Any) -> None:
        self.wrappers: list[str] = []  # outermost first: NON_NULL / LIST
        node = raw
        for _ in range(_MAX_WRAP):
            if not isinstance(node, dict):
                break
            kind = node.get("kind")
            if kind in ("NON_NULL", "LIST"):
                self.wrappers.append(str(kind))
                node = node.get("ofType")
                continue
            break
        node = node if isinstance(node, dict) else {}
        self.kind: str = str(node.get("kind") or "")
        self.name: str | None = node.get("name") if _valid(node.get("name")) else None

    @property
    def non_null(self) -> bool:
        return bool(self.wrappers) and self.wrappers[0] == "NON_NULL"

    def render(self) -> str | None:
        if self.name is None:
            return None
        text = self.name
        for wrapper in reversed(self.wrappers):
            text = f"{text}!" if wrapper == "NON_NULL" else f"[{text}]"
        return text


class _Walker:
    def __init__(self, schema: dict[str, Any], endpoint_path: str) -> None:
        self.schema = schema
        self.endpoint_path = endpoint_path if endpoint_path.startswith("/") else "/" + endpoint_path
        self.types: dict[str, dict[str, Any]] = {}
        for entry in _list(schema.get("types")):
            if isinstance(entry, dict) and _valid(entry.get("name")):
                self.types[entry["name"]] = entry
        self.warnings: list[str] = []

    def root_name(self, key: str) -> str | None:
        ref = self.schema.get(key)
        name = ref.get("name") if isinstance(ref, dict) else None
        return name if _valid(name) else None

    # -- schemas for variables --------------------------------------------------

    def input_schema(self, ref: _TypeRef, depth: int, stack: tuple[str, ...]) -> dict[str, Any]:
        base = self._named_input_schema(ref, depth, stack)
        for wrapper in reversed(ref.wrappers):
            if wrapper == "LIST":
                base = {"type": "array", "items": base}
        return base

    def _named_input_schema(
        self, ref: _TypeRef, depth: int, stack: tuple[str, ...]
    ) -> dict[str, Any]:
        name = ref.name
        if name is None:
            return {}
        type_def = self.types.get(name, {})
        kind = ref.kind or str(type_def.get("kind") or "")
        if kind == "ENUM":
            values = [
                v["name"]
                for v in _list(type_def.get("enumValues"))
                if isinstance(v, dict) and _valid(v.get("name"))
            ]
            return {"type": "string", "enum": values} if values else {"type": "string"}
        if kind == "INPUT_OBJECT":
            if name in stack:
                return {"x-circular-ref": name}
            if depth >= _MAX_INPUT_DEPTH:
                return {"x-truncated": True}
            properties: dict[str, Any] = {}
            required: list[str] = []
            for field in _list(type_def.get("inputFields"))[:200]:
                if not isinstance(field, dict) or not _valid(field.get("name")):
                    continue
                field_ref = _TypeRef(field.get("type"))
                prop = self.input_schema(field_ref, depth + 1, (*stack, name))
                description = _text(field.get("description"))
                if description:
                    prop = {**prop, "description": description}
                default = _default_value(field.get("defaultValue"))
                if default is not _NO_DEFAULT:
                    prop = {**prop, "default": default}
                properties[field["name"]] = prop
                if field_ref.non_null and field.get("defaultValue") is None:
                    required.append(field["name"])
            schema: dict[str, Any] = {"type": "object", "properties": properties}
            if required:
                schema["required"] = required
            return schema
        return dict(_SCALARS.get(name, {"type": "string"}))

    # -- selection sets ---------------------------------------------------------

    def selection(self, type_name: str | None, depth: int, stack: tuple[str, ...]) -> str | None:
        if type_name is None:
            return "{ __typename }"
        type_def = self.types.get(type_name)
        if type_def is None:
            return None if type_name in _SCALARS else "{ __typename }"
        kind = type_def.get("kind")
        if kind in ("SCALAR", "ENUM"):
            return None
        if kind not in ("OBJECT", "INTERFACE"):
            return "{ __typename }"
        scalars: list[str] = []
        nested: list[str] = []
        for field in _list(type_def.get("fields")):
            if not isinstance(field, dict) or not _valid(field.get("name")):
                continue
            if any(
                isinstance(arg, dict)
                and _TypeRef(arg.get("type")).non_null
                and arg.get("defaultValue") is None
                for arg in _list(field.get("args"))
            ):
                continue
            ref = _TypeRef(field.get("type"))
            target = self.types.get(ref.name or "", {})
            target_kind = target.get("kind") or ("SCALAR" if ref.name in _SCALARS else "")
            if target_kind in ("SCALAR", "ENUM"):
                scalars.append(field["name"])
            elif (
                depth < _MAX_SELECTION_DEPTH
                and ref.name is not None
                and ref.name not in stack
                and len(nested) < 3
            ):
                sub = self.selection(ref.name, depth + 1, (*stack, ref.name))
                if sub:
                    nested.append(f"{field['name']} {sub}")
        parts = (scalars + nested)[:_MAX_SELECTED] or ["__typename"]
        return "{ " + " ".join(parts) + " }"

    # -- operations -------------------------------------------------------------

    def endpoints(self) -> list[Endpoint]:
        endpoints: list[Endpoint] = []
        roots = (
            ("query", self.root_name("queryType")),
            ("mutation", self.root_name("mutationType")),
        )
        subscription = self.root_name("subscriptionType")
        if subscription and _list(self.types.get(subscription, {}).get("fields")):
            self.warnings.append("GraphQL subscriptions are not scanned (they need WebSockets)")
        for op_type, root in roots:
            if root is None:
                continue
            root_def = self.types.get(root)
            if root_def is None:
                self.warnings.append(f"root type {root!r} is missing from the schema")
                continue
            for field in _list(root_def.get("fields")):
                if len(endpoints) >= _MAX_FIELDS:
                    self.warnings.append(f"more than {_MAX_FIELDS} root fields; the rest were ignored")
                    return endpoints
                endpoint = self._operation(op_type, field)
                if endpoint is not None:
                    endpoints.append(endpoint)
        if not endpoints:
            self.warnings.append("the GraphQL schema exposes no query or mutation fields")
        return endpoints

    def _operation(self, op_type: str, field: Any) -> Endpoint | None:
        if not isinstance(field, dict) or not _valid(field.get("name")):
            self.warnings.append("skipped a root field with an invalid name")
            return None
        name: str = field["name"]
        var_defs: list[str] = []
        call_args: list[str] = []
        properties: dict[str, Any] = {}
        required: list[str] = []
        for arg in _list(field.get("args")):
            if not isinstance(arg, dict) or not _valid(arg.get("name")):
                continue
            ref = _TypeRef(arg.get("type"))
            rendered = ref.render()
            if rendered is None:
                self.warnings.append(f"{op_type} {name}: argument with an unknown type skipped")
                continue
            arg_name = arg["name"]
            var_defs.append(f"${arg_name}: {rendered}")
            call_args.append(f"{arg_name}: ${arg_name}")
            schema = self.input_schema(ref, 0, ())
            description = _text(arg.get("description"))
            if description:
                schema = {**schema, "description": description}
            default = _default_value(arg.get("defaultValue"))
            if default is not _NO_DEFAULT:
                schema = {**schema, "default": default}
            properties[arg_name] = schema
            if ref.non_null and arg.get("defaultValue") is None:
                required.append(arg_name)
        result = _TypeRef(field.get("type"))
        selection = self.selection(result.name, 1, (result.name,) if result.name else ())
        op_name = name[0].upper() + name[1:]
        document = (
            f"{op_type} {op_name}"
            + (f"({', '.join(var_defs)})" if var_defs else "")
            + " { "
            + name
            + (f"({', '.join(call_args)})" if call_args else "")
            + (f" {selection}" if selection else "")
            + " }"
        )
        variables_schema: dict[str, Any] = {"type": "object", "properties": properties}
        if required:
            variables_schema["required"] = required
        return Endpoint(
            method="POST",
            path=self.endpoint_path,
            operation_id=f"{op_type}.{name}",
            summary=_text(field.get("description")),
            deprecated=field.get("isDeprecated") is True,
            graphql=GraphQLOperation(
                operation_type=op_type,  # type: ignore[arg-type]
                field_name=name,
                document=document,
                variables_schema=variables_schema,
            ),
            source="graphql",
        )


def parse_graphql_introspection(result: dict[str, Any], *, endpoint_path: str = "/graphql") -> ApiSurface:
    """Build a surface from an introspection result.

    Accepts the full HTTP response (``{"data": {"__schema": …}}``), the
    ``data`` member (``{"__schema": …}``) or the bare ``__schema`` object.

    Raises:
        SpecError: if no ``__schema`` is present.
    """
    if not isinstance(result, dict):
        raise SpecError("GraphQL introspection result must be a JSON object")
    warnings: list[str] = []
    data: Any = result.get("data", result)
    if isinstance(result.get("errors"), list) and result["errors"]:
        warnings.append(f"introspection returned {len(result['errors'])} error(s); using partial data")
    schema = data.get("__schema") if isinstance(data, dict) else None
    if schema is None and isinstance(data, dict) and "types" in data and "queryType" in data:
        schema = data
    if not isinstance(schema, dict):
        raise SpecError(
            "not a GraphQL introspection result (no '__schema')",
            hint="Run the query in GRAPHQL_INTROSPECTION_QUERY against the endpoint, "
            "or provide the schema as SDL.",
        )
    walker = _Walker(schema, endpoint_path)
    endpoints = walker.endpoints()
    return ApiSurface(
        title=None,
        spec_format="graphql",
        servers=[],
        endpoints=endpoints,
        warnings=warnings + walker.warnings,
    )


def parse_graphql_sdl(sdl: str, *, endpoint_path: str = "/graphql") -> ApiSurface:
    """Build a surface from a GraphQL schema definition (SDL) document.

    Raises:
        SpecError: when the SDL is invalid or too large.
    """
    from graphql import GraphQLError, build_ast_schema, introspection_from_schema, parse

    if not isinstance(sdl, str):
        raise SpecError("GraphQL SDL must be text")
    if len(sdl) > DEFAULT_MAX_BYTES:
        raise SpecError("GraphQL SDL is larger than the size limit")
    try:
        document = parse(sdl, no_location=False, max_tokens=500_000)
        schema = build_ast_schema(document)
        introspection = introspection_from_schema(schema)
    except GraphQLError as exc:
        raise SpecError(f"invalid GraphQL SDL: {exc.message}") from exc
    except RecursionError as exc:
        raise SpecError("GraphQL SDL is nested too deeply") from exc
    except (TypeError, ValueError) as exc:
        raise SpecError(f"invalid GraphQL SDL: {exc}") from exc
    return parse_graphql_introspection(dict(introspection), endpoint_path=endpoint_path)


_SDL_HINT: Final = re.compile(
    r"^\s*(?:extend\s+)?(?:type|schema|input|enum|interface|union|scalar|directive)\b",
    re.MULTILINE,
)


def looks_like_sdl(text: str) -> bool:
    """Cheap sniffing of GraphQL SDL text."""
    return bool(_SDL_HINT.search(text)) and "{" in text


__all__ = [
    "GRAPHQL_INTROSPECTION_QUERY",
    "looks_like_sdl",
    "parse_graphql_introspection",
    "parse_graphql_sdl",
]
