"""Baseline request building and payload injection.

Every active check works the same way: take a *valid, benign* request for an
endpoint (:func:`build_baseline_request`), enumerate the places a payload can
go (:func:`injection_points`), and derive attack requests with
:func:`inject`, which never mutates its input. :func:`without_auth` and
:func:`with_identity` derive the variants used by access-control checks.

Placement is location-exact: path parameters go into ``path_params`` (the
executor percent-encodes them), query parameters into the query string even
for POST, headers/cookies into headers/cookies, and body fields into the
body format the endpoint declares (JSON pointer for JSON and GraphQL
variables, field names for urlencoded and multipart forms, element paths for
XML). JSON payloads may be any JSON value, so operator injection such as
``{"$ne": null}`` is sent as an object, not as a string.
"""

from __future__ import annotations

import copy
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator, Mapping
from typing import Any, Final, Literal
from urllib.parse import quote

from chaos_kitten.ingest.examples import example_for_schema
from chaos_kitten.ingest.jsonpointer import (
    join_pointer,
    resolve_pointer,
    set_pointer,
    split_pointer,
)
from chaos_kitten.ingest.mcp import MCP_ACCEPT, MCP_ENDPOINT_TAG, mcp_request_body
from chaos_kitten.ingest.openapi import split_operation_path
from chaos_kitten.ingest.postman import is_secret_name
from chaos_kitten.ingest.schemas import (
    BODY_ENCODING_KEY,
    PARAM_CONTENT_TYPE_KEY,
    declared_types,
    first_variant,
    is_binary,
    is_nullable,
    json_type_of,
    object_properties,
    primary_type,
    schema_at,
)
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.http import (
    Body,
    FilePart,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestSpec,
)
from chaos_kitten.models.surface import (
    ApiSurface,
    Endpoint,
    McpTool,
    Parameter,
    RequestBody,
)

InjectMode = Literal["replace", "append"]

_AUTH_HEADERS: Final = frozenset({"authorization", "proxy-authorization", "cookie"})
_NEVER_INJECT_HEADERS: Final = frozenset(
    {"host", "content-length", "content-type", "transfer-encoding", "connection"}
)
_TEMPLATE: Final = re.compile(r"\{([^{}/]+)\}")
_XML_NAME: Final = re.compile(r"[^A-Za-z0-9_.-]")
_MAX_POINTS: Final = 500
_MAX_WALK_DEPTH: Final = 32
_MAX_ARRAY_POINTS: Final = 3
_FILE_CONTENT: Final = "chaos kitten test file\n"
_JSON_ALIASES: Final = frozenset({"*/*", "application/*", "text/json"})


# --------------------------------------------------------------------------- values


def to_text(value: Any) -> str:
    """Render a value the way it appears in a URL, header or form field."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return json.dumps(value)
    try:
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _param_value(param: Parameter) -> Any:
    if param.example is not None:
        return param.example
    return example_for_schema(param.json_schema, field_name=param.name)


def _has_explicit_value(param: Parameter) -> bool:
    schema = param.json_schema
    return param.example is not None or any(
        k in schema for k in ("example", "examples", "default", "enum", "const")
    )


def _auth_params(surface: ApiSurface | None) -> set[tuple[ParamLocation, str]]:
    """``(location, lower-case name)`` of every apiKey credential the surface declares."""
    names: set[tuple[ParamLocation, str]] = set()
    if surface is not None:
        for scheme in surface.security_schemes.values():
            if (
                scheme.type == "apiKey"
                and scheme.location is not None
                and scheme.param_name
            ):
                names.add((scheme.location, scheme.param_name.lower()))
    return names


def _is_auth_param(
    location: ParamLocation, name: str, auth: set[tuple[ParamLocation, str]]
) -> bool:
    lower = name.lower()
    if (location, lower) in auth:
        return True
    if location == ParamLocation.HEADER:
        return (
            lower in _AUTH_HEADERS
            or lower in _NEVER_INJECT_HEADERS
            or is_secret_name(name)
        )
    if location == ParamLocation.COOKIE:
        return is_secret_name(name)
    return False


def _pct(value: str) -> str:
    """Percent-encode a path value so it decodes to exactly ``value``."""
    return quote(value, safe="", errors="surrogatepass")


def _is_json_media(media_type: Any) -> bool:
    if not isinstance(media_type, str):
        return False
    media = media_type.split(";", 1)[0].strip().lower()
    return media in ("application/json", "text/json") or media.endswith("+json")


def _content_text(value: Any, media_type: str) -> str:
    """A ``content``-declared parameter value: JSON text for JSON media types."""
    if _is_json_media(media_type):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, default=str)
    return to_text(value)


def _bracket_pairs(prefix: str, value: Any, depth: int = 0) -> list[tuple[str, str]]:
    """Nested form/query notation: ``a[b][c]=v``, ``a[]=v``, ``a[0][b]=v``.

    The de-facto encoding of nested values understood by Rack/Rails, PHP,
    Express (``qs``) and Stripe-style APIs (OpenAPI ``deepObject``).
    """
    if depth > _MAX_WALK_DEPTH:
        return [(prefix, to_text(value))]
    if isinstance(value, dict):
        pairs: list[tuple[str, str]] = []
        for key, item in value.items():
            pairs.extend(_bracket_pairs(f"{prefix}[{key}]", item, depth + 1))
        return pairs
    if isinstance(value, list):
        if all(not isinstance(item, (dict, list)) for item in value):
            return [(f"{prefix}[]", to_text(item)) for item in value]
        pairs = []
        for index, item in enumerate(value):
            pairs.extend(_bracket_pairs(f"{prefix}[{index}]", item, depth + 1))
        return pairs
    return [(prefix, to_text(value))]


def _serialize_query(param: Parameter, value: Any) -> list[tuple[str, str]]:
    schema = param.json_schema
    name = param.name
    content_type = schema.get(PARAM_CONTENT_TYPE_KEY)
    if isinstance(content_type, str):
        return [(name, _content_text(value, content_type))]
    style = schema.get("x-style", "form")
    explode = schema.get("x-explode", style == "form")
    collection = schema.get("x-collection-format")
    if collection is not None:  # Swagger 2.0
        explode = collection == "multi"
        style = {
            "ssv": "spaceDelimited",
            "pipes": "pipeDelimited",
            "tsv": "tabDelimited",
        }.get(str(collection), "form")
    if style == "deepObject" and isinstance(value, (dict, list)):
        return _bracket_pairs(name, value)
    if isinstance(value, list):
        if explode:
            return [(name, to_text(v)) for v in value]
        sep = {"spaceDelimited": " ", "pipeDelimited": "|", "tabDelimited": "\t"}.get(
            str(style), ","
        )
        return [(name, sep.join(to_text(v) for v in value))]
    if isinstance(value, dict):
        if explode:
            return [(str(k), to_text(v)) for k, v in value.items()]
        return [(name, ",".join(f"{k},{to_text(v)}" for k, v in value.items()))]
    return [(name, to_text(value))]


def _simple_text(value: Any, schema: Mapping[str, Any] | None = None) -> str:
    """OpenAPI ``simple`` style (header and cookie parameters)."""
    content_type = schema.get(PARAM_CONTENT_TYPE_KEY) if schema else None
    if isinstance(content_type, str):
        return _content_text(value, content_type)
    explode = bool(schema and schema.get("x-explode") is True)
    if isinstance(value, list):
        return ",".join(to_text(v) for v in value)
    if isinstance(value, dict):
        if explode:
            return ",".join(f"{k}={to_text(v)}" for k, v in value.items())
        return ",".join(f"{k},{to_text(v)}" for k, v in value.items())
    return to_text(value)


def _path_parts(param: Parameter, value: Any) -> tuple[str, str]:
    """``(template prefix, value)`` of a path parameter in its OpenAPI style.

    ``simple`` / ``label`` (``.5``) / ``matrix`` (``;id=5``) with ``explode``,
    as RFC 6570 defines them. The executor percent-encodes path values, which
    would escape the style's own delimiters, so everything but the last
    scalar goes into the path template, already encoded (``;color=blue;color=``)
    and the last scalar stays the (injectable) parameter value.
    """
    schema = param.json_schema
    content_type = schema.get(PARAM_CONTENT_TYPE_KEY)
    if isinstance(content_type, str):
        return "", _content_text(value, content_type)
    style = schema.get("x-style", "simple")
    explode = schema.get("x-explode") is True
    name = _pct(param.name)
    lead = {"matrix": f";{name}=", "label": "."}.get(str(style), "")
    if isinstance(value, list) and value:
        items = [to_text(v) for v in value]
        if style == "matrix" and explode:
            prefix = "".join(f";{name}={_pct(i)}" for i in items[:-1]) + f";{name}="
        else:
            sep = "." if style == "label" and explode else ","
            prefix = lead + "".join(_pct(i) + sep for i in items[:-1])
        return prefix, items[-1]
    if isinstance(value, dict) and value:
        pairs = [(str(k), to_text(v)) for k, v in value.items()]
        last_key, last_value = pairs[-1]
        if explode:
            sep = {"matrix": ";", "label": "."}.get(str(style), ",")
            head = sep if style in ("matrix", "label") else ""
            done = "".join(f"{_pct(k)}={_pct(v)}{sep}" for k, v in pairs[:-1])
            return f"{head}{done}{_pct(last_key)}=", last_value
        flat = [part for pair in pairs for part in pair]
        return lead + "".join(_pct(part) + "," for part in flat[:-1]), last_value
    if isinstance(value, (list, dict)):
        return lead, ""
    return lead, to_text(value)


# --------------------------------------------------------------------------- bodies


def body_example(request_body: RequestBody) -> Any:
    """Example value for a request body: schema-generated, overlaid with the spec's example.

    Explicit example values are only kept for writable declared properties, so
    ``readOnly`` fields and undeclared extras never reach a baseline.
    """
    schema = request_body.json_schema
    generated = example_for_schema(schema)
    explicit = request_body.example
    if explicit is None:
        return generated
    props = object_properties(schema)
    if isinstance(explicit, dict) and isinstance(generated, dict) and props:
        merged = dict(generated)
        for key, value in explicit.items():
            prop = props.get(str(key))
            if prop is None or prop.get("readOnly") is True:
                continue
            if value is None and not is_nullable(prop):
                continue  # keep the generated value: null would be invalid
            merged[str(key)] = copy.deepcopy(value)
        return merged
    expected = primary_type(schema)
    if not schema or expected is None or json_type_of(explicit) == expected:
        return copy.deepcopy(explicit)
    return generated


def _encodings(schema: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    raw = schema.get(BODY_ENCODING_KEY)
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in raw.items() if isinstance(v, dict)}


def _form_pairs(
    name: str, value: Any, encoding: Mapping[str, Any]
) -> list[tuple[str, str]]:
    """One urlencoded property, per its Encoding Object (OpenAPI defaults otherwise)."""
    if _is_json_media(encoding.get("contentType")):
        return [(name, _content_text(value, "application/json"))]
    style = encoding.get("style")
    explode = encoding.get("explode", style in (None, "form"))
    if isinstance(value, dict):
        if style == "form":  # explicit form style: flattened / comma-joined members
            if explode:
                return [(str(k), to_text(v)) for k, v in value.items()]
            return [(name, ",".join(f"{k},{to_text(v)}" for k, v in value.items()))]
        # deepObject, and the de-facto default for nested values (never JSON text).
        return _bracket_pairs(name, value)
    if isinstance(value, list):
        if style == "deepObject" or any(isinstance(v, (dict, list)) for v in value):
            return _bracket_pairs(name, value)
        if explode:
            return [(name, to_text(v)) for v in value]
        sep = {"spaceDelimited": " ", "pipeDelimited": "|"}.get(str(style), ",")
        return [(name, sep.join(to_text(v) for v in value))]
    return [(name, to_text(value))]


def _form_fields(
    value: Any, schema: Mapping[str, Any] | None = None
) -> list[tuple[str, str]]:
    """``application/x-www-form-urlencoded`` fields of a body value.

    Scalars and arrays of scalars follow the OpenAPI default (``form``,
    exploded: ``tag=a&tag=b``); nested objects use bracket notation
    (``address[city]=…``), as do ``deepObject`` properties; properties with
    a JSON ``contentType`` are sent as JSON text.
    """
    if not isinstance(value, dict):
        return []
    encodings = _encodings(schema or {})
    fields: list[tuple[str, str]] = []
    for key, item in value.items():
        fields.extend(_form_pairs(str(key), item, encodings.get(str(key), {})))
    return fields


# Minimal valid files for declared part types, so upload handlers that sniff
# magic bytes accept the baseline. Text is latin-1 round-tripped by the executor.
_PNG: Final = bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000b4944415478da636000020000050001e9fadcd80000000049454e44ae426082"
).decode("latin-1")
_GIF: Final = (
    b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00"
    b"\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
).decode("latin-1")
_PDF: Final = "%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
_FILE_SAMPLES: Final[dict[str, tuple[str, str]]] = {
    "image/png": ("kitten.png", _PNG),
    "image/gif": ("kitten.gif", _GIF),
    "application/pdf": ("kitten.pdf", _PDF),
    "application/json": ("kitten.json", '{"kitten": true}'),
    "text/csv": ("kitten.csv", "name\nkitten\n"),
    "application/xml": ("kitten.xml", "<kitten/>"),
    "text/xml": ("kitten.xml", "<kitten/>"),
    "text/plain": ("kitten.txt", _FILE_CONTENT),
}
_WILDCARD_SAMPLES: Final[dict[str, str]] = {"image": "image/png", "text": "text/plain"}


def _file_part(
    field: str, prop: Mapping[str, Any], encoding: Mapping[str, Any]
) -> FilePart:
    """A file part honouring the declared part type (``encoding.contentType``,
    else the schema's ``contentMediaType``); ``text/plain`` when undeclared."""
    declared = encoding.get("contentType") or prop.get("contentMediaType")
    media = "text/plain"
    if isinstance(declared, str) and declared.strip():
        first = declared.split(",", 1)[0].split(";", 1)[0].strip().lower()
        major, _, minor = first.partition("/")
        if minor == "*":
            media = _WILDCARD_SAMPLES.get(major, "application/octet-stream")
        elif first and first != "*/*":
            media = first
    filename, content = _FILE_SAMPLES.get(media, ("kitten.bin", _FILE_CONTENT))
    return FilePart(field=field, filename=filename, content=content, content_type=media)


def _multipart(value: Any, schema: dict[str, Any]) -> MultipartBody:
    props = object_properties(schema)
    encodings = _encodings(schema)
    fields: list[tuple[str, str]] = []
    files: list[FilePart] = []
    if not isinstance(value, dict):
        files.append(
            FilePart(
                field="file",
                filename="kitten.txt",
                content=_FILE_CONTENT,
                content_type="text/plain",
            )
        )
        return MultipartBody(fields=fields, files=files)
    for key, item in value.items():
        prop = props.get(str(key), {})
        items_schema = prop.get("items") if isinstance(prop.get("items"), dict) else {}
        encoding = encodings.get(str(key), {})
        if is_binary(prop) or is_binary(items_schema):
            files.append(
                _file_part(
                    str(key),
                    items_schema if is_binary(items_schema) else prop,
                    encoding,
                )
            )
        elif isinstance(item, list):
            fields.extend((str(key), to_text(v)) for v in item)
        else:
            fields.append((str(key), to_text(item)))
    return MultipartBody(fields=fields, files=files)


def _xml_name(name: str, fallback: str = "item") -> str:
    cleaned = _XML_NAME.sub("_", name) or fallback
    if not (cleaned[0].isalpha() or cleaned[0] == "_") or cleaned.lower().startswith(
        "xml"
    ):
        cleaned = "_" + cleaned
    return cleaned


def _xml_fill(element: ET.Element, value: Any, depth: int) -> None:
    if depth > _MAX_WALK_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, list):
                for entry in item:
                    _xml_fill(
                        ET.SubElement(element, _xml_name(str(key))), entry, depth + 1
                    )
            else:
                _xml_fill(ET.SubElement(element, _xml_name(str(key))), item, depth + 1)
    elif isinstance(value, list):
        for entry in value:
            _xml_fill(ET.SubElement(element, "item"), entry, depth + 1)
    else:
        element.text = to_text(value)


def to_xml(value: Any, root: str = "request") -> str:
    """Serialize a JSON-like value to XML (no DTD; text is escaped)."""
    element = ET.Element(_xml_name(root, "request"))
    _xml_fill(element, value, 0)
    return '<?xml version="1.0" encoding="UTF-8"?>' + ET.tostring(
        element, encoding="unicode"
    )


def _build_body(endpoint: Endpoint) -> tuple[Body | None, str | None]:
    """Return ``(body, explicit Content-Type header or None)``."""
    if endpoint.mcp is not None:
        arguments = example_for_schema(endpoint.mcp.input_schema)
        return (
            JsonBody(
                value=mcp_request_body(
                    endpoint.mcp, arguments if isinstance(arguments, dict) else None
                )
            ),
            None,
        )
    if endpoint.graphql is not None:
        variables = example_for_schema(endpoint.graphql.variables_schema)
        match = re.match(
            r"\s*(?:query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)",
            endpoint.graphql.document,
        )
        return (
            GraphQLBody(
                query=endpoint.graphql.document,
                variables=variables
                if isinstance(variables, dict) and variables
                else None,
                operation_name=match.group(1) if match else None,
            ),
            None,
        )
    body = endpoint.request_body
    if body is None:
        return None, None
    value = body_example(body)
    media = body.media_type.lower()
    if body.is_json or media in _JSON_ALIASES:
        custom = media if media not in ("application/json", *_JSON_ALIASES) else None
        return JsonBody(value=value), custom
    if body.is_form:
        return FormBody(fields=_form_fields(value, body.json_schema)), None
    if body.is_multipart:
        return _multipart(value, body.json_schema), None
    if body.is_xml:
        xml_meta = body.json_schema.get("xml")
        root = xml_meta.get("name") if isinstance(xml_meta, dict) else None
        return RawBody(
            content=to_xml(value, str(root or "request")), content_type=media
        ), None
    if is_binary(body.json_schema) or media == "application/octet-stream":
        return RawBody(content=_FILE_CONTENT, content_type=media), None
    if isinstance(value, (dict, list)):
        return RawBody(content=to_text(value), content_type=media), None
    return RawBody(
        content=to_text(value) if value is not None else "test", content_type=media
    ), None


# --------------------------------------------------------------------------- safety

# Verbs whose operations destroy, revoke or disrupt state. Matched as whole
# tokens of operation names (camelCase, snake_case, kebab-case, ``a.b``,
# AIP ``:verb``), so ``productDelete``, ``bulkDeleteUsers``,
# ``/users/{id}/delete-account``, ``documents:batchDelete`` and
# ``VirtualMachines_PowerOff`` are caught while ``/deleted-items`` is not.
_DESTRUCTIVE_VERBS: Final = frozenset(
    {
        "delete",
        "remove",
        "destroy",
        "purge",
        "drop",
        "wipe",
        "erase",
        "truncate",
        "obliterate",
        "nuke",
        "prune",
        "discard",
        "trash",
        "evict",
        "flush",
        "clear",
        "empty",
        "revoke",
        "invalidate",
        "expire",
        "cancel",
        "void",
        "refund",
        "terminate",
        "kill",
        "abort",
        "halt",
        "stop",
        "shutdown",
        "poweroff",
        "reboot",
        "restart",
        "close",
        "deactivate",
        "disable",
        "suspend",
        "ban",
        "archive",
        "unpublish",
        "uninstall",
        "unsubscribe",
        "unregister",
        "deregister",
        "unenroll",
        "unlink",
        "detach",
        "disconnect",
        "decommission",
        "deprovision",
        "reset",
        "rollback",
        "revert",
        "restore",
        "logout",
        "logoff",
        "signout",
    }
)
# Two-token spellings of the same verbs (``PowerOff``, ``log-out``).
_DESTRUCTIVE_BIGRAMS: Final = frozenset(
    {
        ("power", "off"),
        ("shut", "down"),
        ("log", "out"),
        ("log", "off"),
        ("sign", "out"),
        ("tear", "down"),
    }
)
# Safe methods are only checked where the *verb* of the name sits (first
# token of the operationId or last path segment, ``:verb`` suffixes), with
# unambiguous verbs: ``GET /users/{id}/delete`` and ``GET /logout`` are
# destructive, ``GET /users/{id}/archive`` and ``GET /deleted-items`` are not.
_SAFE_METHOD_VERBS: Final = frozenset(
    {
        "delete",
        "remove",
        "destroy",
        "purge",
        "drop",
        "wipe",
        "erase",
        "truncate",
        "revoke",
        "cancel",
        "terminate",
        "kill",
        "uninstall",
        "unsubscribe",
        "unregister",
        "deregister",
        "deactivate",
        "disable",
        "shutdown",
        "poweroff",
        "reboot",
        "logout",
        "logoff",
        "signout",
    }
)
_SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
_DESTRUCTIVE_METHODS: Final = frozenset({"DELETE", "PURGE"})
_HTTP_VERB_TOKENS: Final = frozenset(
    {"get", "post", "put", "patch", "head", "options", "http"}
)
_WORD: Final = re.compile(r"[A-Za-z0-9]+")
_CAMEL_BOUNDARY: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_MAX_NAME: Final = 512


def _verb_tokens(text: str | None) -> list[str]:
    """Lower-case word tokens of an operation name (``DELETEUser`` -> delete, user)."""
    if not text:
        return []
    tokens: list[str] = []
    for word in _WORD.findall(text[:_MAX_NAME]):
        tokens.extend(part.lower() for part in _CAMEL_BOUNDARY.split(word) if part)
    return tokens


def _has_destructive_verb(tokens: list[str], verbs: frozenset[str]) -> bool:
    if any(token in verbs for token in tokens):
        return True
    return verbs is _DESTRUCTIVE_VERBS and any(
        pair in _DESTRUCTIVE_BIGRAMS for pair in zip(tokens, tokens[1:], strict=False)
    )


def _name_parts(
    endpoint: Endpoint,
) -> tuple[list[list[str]], list[list[str]], list[list[str]]]:
    """``(verb-position, RPC operation, all)`` name token lists of a REST operation."""
    pure_path, _separator, discriminators = split_operation_path(endpoint.path)
    literal: list[list[str]] = []
    custom: list[list[str]] = []
    for segment in pure_path.split("/"):
        if not segment:
            continue
        if _TEMPLATE.search(segment):
            # ``{name}:purge`` (Google AIP custom method): the text outside braces.
            outside = _TEMPLATE.sub(" ", segment)
            if ":" in outside:
                custom.append(_verb_tokens(outside.split(":", 1)[1]))
            continue
        head, colon, verb = segment.partition(":")
        literal.append(_verb_tokens(head))
        if colon:
            custom.append(_verb_tokens(verb))
    op_tokens = _verb_tokens(endpoint.operation_id)
    while op_tokens and op_tokens[0] in _HTTP_VERB_TOKENS:
        op_tokens = op_tokens[1:]
    rpc = [_verb_tokens(value) for _name, value in discriminators]
    verb_slots = list(custom)
    if op_tokens:
        verb_slots.append(op_tokens[:1])
    if literal and literal[-1]:
        verb_slots.append(literal[-1][:1])
    return verb_slots, rpc, [*literal, *custom, *rpc, op_tokens]


def mcp_may_change_state(tool: McpTool) -> bool:
    """Whether calling MCP ``tool`` may change state (safe mode skips it).

    Only tools annotated ``readOnlyHint: true``, not ``destructiveHint:
    true``, and whose name and title carry no destructive verb are
    considered read-only (MCP defaults ``readOnlyHint`` to false, and
    annotations are untrusted hints, so the name is checked as well). The
    server pseudo-operation (``tools/list``) never changes state.
    """
    if tool.kind == "server":
        return False
    if not tool.read_only_hint or tool.annotations.get("destructiveHint") is True:
        return True
    return any(
        _has_destructive_verb(_verb_tokens(text), _DESTRUCTIVE_VERBS)
        for text in (tool.name, tool.title)
    )


def is_destructive(endpoint: Endpoint) -> bool:
    """Whether sending even a benign request may destroy or disrupt server state.

    Safe mode relies on this for everything but ``DELETE`` (the executor
    blocks only ``DELETE``/``PURGE`` and requests marked destructive), so it
    errs on the side of caution:

    * ``DELETE`` / ``PURGE``;
    * MCP tools unless :func:`mcp_may_change_state` says they are read-only;
    * GraphQL mutations whose field name contains a destructive verb anywhere
      (``deleteUser``, ``productDelete``, ``bulkDeleteUsers``, ``orderCancel``);
      queries are read-only by definition and never match;
    * other methods: a destructive verb in any token of the operationId, of
      any literal path segment, of an AIP ``:verb`` suffix or of an RPC
      discriminator (``/#Action=TerminateInstances``): ``POST /api/deleteUser``,
      ``POST /users/{id}/delete-account``, ``POST /v1/{name}:purge``;
    * ``GET``/``HEAD``/``OPTIONS``/``TRACE``: RPC discriminators as above;
      otherwise only the verb position with unambiguous verbs
      (``GET /users/{id}/delete``, ``GET /logout``; not ``GET /deleted-items``).
    """
    if endpoint.mcp is not None:
        return mcp_may_change_state(endpoint.mcp)
    if endpoint.method in _DESTRUCTIVE_METHODS:
        return True
    if endpoint.graphql is not None:
        if endpoint.graphql.operation_type != "mutation":
            return False
        return _has_destructive_verb(
            _verb_tokens(endpoint.graphql.field_name), _DESTRUCTIVE_VERBS
        )
    verb_slots, rpc_names, all_names = _name_parts(endpoint)
    if endpoint.method in _SAFE_METHODS:
        # An RPC discriminator names the operation whatever the HTTP method
        # (AWS Query: ``GET /?Action=StopInstances`` stops instances).
        return any(
            _has_destructive_verb(t, _DESTRUCTIVE_VERBS) for t in rpc_names
        ) or any(_has_destructive_verb(t, _SAFE_METHOD_VERBS) for t in verb_slots)
    return any(
        _has_destructive_verb(tokens, _DESTRUCTIVE_VERBS) for tokens in all_names
    )


#: Verbs of GraphQL mutations that only create something new.
_CREATE_VERBS: Final = frozenset(
    {"create", "add", "new", "insert", "register", "signup", "submit", "upload", "post"}
)
#: Verbs that change something that exists (``createOrUpdateX`` is not create-only).
_UPDATE_VERBS: Final = frozenset(
    {
        "update",
        "upsert",
        "set",
        "unset",
        "edit",
        "modify",
        "change",
        "patch",
        "put",
        "replace",
        "rename",
        "save",
        "assign",
        "unassign",
        "grant",
        "promote",
        "demote",
        "merge",
        "move",
        "toggle",
        "enable",
        "approve",
        "reject",
        "mark",
        "link",
        "attach",
        "transfer",
        "publish",
    }
)


def is_create_mutation(field_name: str) -> bool:
    """Whether a GraphQL mutation only creates something (``createUser``, ``productAdd``).

    The create verb must name the operation (first or last word), no word may
    update something (``createOrUpdateUser``, ``setRole``) and nothing may be
    added *to* an existing object (``addRoleToUser``, ``addToCart``): unknown
    names count as updates.
    """
    tokens = _verb_tokens(field_name)
    if not tokens or any(t in _UPDATE_VERBS for t in tokens):
        return False
    if any(t in ("to", "into") for t in tokens[1:]):
        return False
    if ("sign", "up") in zip(tokens, tokens[1:], strict=False):
        return True
    return tokens[0] in _CREATE_VERBS or tokens[-1] in _CREATE_VERBS


def writes_existing_object(endpoint: Endpoint) -> bool:
    """Whether a request to ``endpoint`` changes an object that already exists.

    ``PUT`` / ``PATCH`` on REST operations, and GraphQL mutations that do not
    only create something (:func:`is_create_mutation`). Safe mode keeps the
    advanced phases (fuzzing) and privilege-escalation probes (mass
    assignment) off such operations unless they target an object the scan
    created itself. ``DELETE`` and MCP tools are covered by
    :func:`is_destructive`.
    """
    if endpoint.mcp is not None:
        return False
    if endpoint.graphql is not None:
        return endpoint.graphql.operation_type == "mutation" and not (
            is_create_mutation(endpoint.graphql.field_name)
        )
    return endpoint.method in ("PUT", "PATCH")


# --------------------------------------------------------------------------- baseline


def build_baseline_request(
    endpoint: Endpoint,
    *,
    surface: ApiSurface | None = None,
    path_values: Mapping[str, str] | None = None,
) -> RequestSpec:
    """Build a valid, benign request for ``endpoint``.

    * path parameters: ``path_values`` > declared example > generated example;
    * query parameters: required and optional ones (realistic values);
    * header / cookie parameters: required ones plus optional ones that have an
      explicit example/default; credentials (apiKey schemes of ``surface``,
      ``Authorization``, secret-looking names) are never included — the
      executor attaches the identity's credentials;
    * body: the declared media type, schema-generated with the spec's example
      overlaid (``readOnly`` fields excluded); GraphQL endpoints get a
      :class:`GraphQLBody` with generated variables.

    The path is ``endpoint.base_path + endpoint.path`` (relative to the
    target), without an operation discriminator (``/#Action=X`` is sent as
    ``/?Action=X``). Path parameters follow their ``style`` (``simple``,
    ``label`` ``.5``, ``matrix`` ``;id=5``): style delimiters are written into
    the path template so only the value itself is percent-encoded.
    Parameters declared with ``content`` are serialized as that media type
    (``filter={"a":1}``). Form bodies honour the Encoding Object (nested
    values use ``a[b]=v`` notation, never JSON text) and multipart file parts
    their declared ``contentType``.
    Requests for :func:`is_destructive` endpoints are marked ``destructive``
    (the executor blocks them unless destructive mode is on).

    MCP tools get a JSON-RPC ``tools/call`` body (``params.arguments``
    generated from the tool's ``inputSchema``; ``tools/list`` for the MCP
    server pseudo-operation), are sent to the configured MCP endpoint as is
    (path or absolute URL) with the MCP ``Accept`` header, and are tagged
    with :data:`~chaos_kitten.ingest.mcp.MCP_ENDPOINT_TAG` so the engine sends
    them on the identity's MCP session.
    """
    overrides = dict(path_values or {})
    auth = _auth_params(surface)
    # ``/#Action=X`` / ``/rpc?action=y`` path keys: the discriminator is a
    # (pinned) query parameter, never part of the request path.
    template, _separator, discriminators = split_operation_path(endpoint.path)

    path_params: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.PATH):
        if param.name in overrides:
            prefix, text = _path_parts(param, None)
            text = str(overrides[param.name])
        else:
            prefix, text = _path_parts(param, _param_value(param))
            text = text or "1"
        path_params[param.name] = text
        if prefix:  # label / matrix / multi-valued styles: delimiters stay literal
            placeholder = "{" + param.name + "}"
            template = template.replace(placeholder, prefix + placeholder, 1)
    for name in _TEMPLATE.findall(template):
        if name not in path_params:
            path_params[name] = str(overrides.get(name, "1"))

    query: list[tuple[str, str]] = []
    for param in endpoint.params_in(ParamLocation.QUERY):
        if _is_auth_param(ParamLocation.QUERY, param.name, auth):
            continue
        query.extend(_serialize_query(param, _param_value(param)))
    declared = {p.name for p in endpoint.parameters} | {
        p.name.lower() for p in endpoint.params_in(ParamLocation.HEADER)
    }
    for name, value in discriminators:
        if name not in declared and name.lower() not in declared:
            query.append((name, value))

    headers: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.HEADER):
        if _is_auth_param(ParamLocation.HEADER, param.name, auth):
            continue
        if param.required or _has_explicit_value(param):
            headers[param.name] = _simple_text(_param_value(param), param.json_schema)

    cookies: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.COOKIE):
        if _is_auth_param(ParamLocation.COOKIE, param.name, auth):
            continue
        if param.required or _has_explicit_value(param):
            cookies[param.name] = _simple_text(_param_value(param), param.json_schema)

    body, content_type = _build_body(endpoint)
    if content_type:
        headers["Content-Type"] = content_type
    tags = {"endpoint": endpoint.key}
    path = (endpoint.base_path + template) or "/"
    if endpoint.mcp is not None:
        headers["Accept"] = MCP_ACCEPT
        tags[MCP_ENDPOINT_TAG] = endpoint.mcp.endpoint
        path = endpoint.mcp.endpoint

    return RequestSpec(
        method=endpoint.method,
        path=path,
        path_params=path_params,
        query=query,
        headers=headers,
        cookies=cookies,
        body=body,
        identity="default",
        destructive=is_destructive(endpoint),
        tags=tags,
    )


# --------------------------------------------------------------------------- injection points


def _child_schema(schema: Any, token: str) -> Any:
    """Sub-schema for one instance step (property, array item or map value)."""
    node = first_variant(schema)
    if not isinstance(node, dict):
        return None
    props = node.get("properties")
    if isinstance(props, dict) and isinstance(props.get(token), dict):
        return props[token]
    items = node.get("items")
    if token.isdigit() and isinstance(items, dict):
        return items
    additional = node.get("additionalProperties")
    return additional if isinstance(additional, dict) else None


def _schema_type(schema: Any, leaf: Any) -> str:
    """Declared type of a leaf (``file`` for binary strings), else its JSON type."""
    sub = first_variant(schema)
    if isinstance(sub, dict):
        declared = primary_type(sub)
        if declared is not None:
            return "file" if declared == "string" and is_binary(sub) else declared
    return json_type_of(leaf)


def _walk_json(
    value: Any, schema: Any, tokens: list[str], depth: int
) -> Iterator[tuple[list[str], str]]:
    """Yield ``(pointer tokens, type)`` for every scalar/empty-container leaf.

    The schema is descended alongside the value, so typing every leaf costs
    O(1) instead of a walk from the root.
    """
    if depth > _MAX_WALK_DEPTH:
        return
    if isinstance(value, dict) and value:
        for key, item in value.items():
            token = str(key)
            yield from _walk_json(
                item, _child_schema(schema, token), [*tokens, token], depth + 1
            )
    elif isinstance(value, list) and value:
        for index, item in enumerate(value[:_MAX_ARRAY_POINTS]):
            token = str(index)
            yield from _walk_json(
                item, _child_schema(schema, token), [*tokens, token], depth + 1
            )
    else:
        yield tokens, _schema_type(schema, value)


_BRACKETS: Final = re.compile(r"\[([^\[\]]*)\]")


def _form_tokens(name: str) -> list[str]:
    """Schema path of a form field name: ``address[city]`` -> address, city;
    ``expand[]`` -> expand, 0 (array item)."""
    head, bracket, _rest = name.partition("[")
    if not bracket or not head or not name.endswith("]"):
        return [name]
    return [head, *(token or "0" for token in _BRACKETS.findall(name[len(head) :]))]


def _leaf_type(schema: dict[str, Any] | None, tokens: list[str], leaf: Any) -> str:
    """Type of the value at ``tokens`` (form/multipart fields: one token)."""
    sub = schema_at(schema, tokens) if schema else None
    return _schema_type(sub, leaf)


def _param_type(param: Parameter | None) -> str:
    if param is None:
        return "string"
    return primary_type(param.json_schema) or (
        declared_types(param.json_schema)[0]
        if declared_types(param.json_schema)
        else "string"
    )


def _declares_dtd(content: str) -> bool:
    upper = content.upper()
    return "<!DOCTYPE" in upper or "<!ENTITY" in upper


def _xml_points(content: str) -> list[tuple[str, str]]:
    """``(element path, type)`` for leaf elements of a generated XML body."""
    if _declares_dtd(content):
        return []
    try:
        # Safe: DTDs (and thus entities) are refused above; expat never fetches.
        root = ET.fromstring(content)  # noqa: S314
    except ET.ParseError:
        return []
    out: list[tuple[str, str]] = []

    def walk(element: ET.Element, path: list[str], depth: int) -> None:
        if depth > _MAX_WALK_DEPTH or len(out) >= _MAX_POINTS:
            return
        children = list(element)
        if not children:
            out.append((join_pointer(path), "string"))
            return
        seen: set[str] = set()
        for child in children:
            if child.tag in seen:
                continue
            seen.add(child.tag)
            walk(child, [*path, child.tag], depth + 1)

    walk(root, [root.tag], 0)
    return out


def injection_points(
    endpoint: Endpoint, request: RequestSpec, *, surface: ApiSurface | None = None
) -> list[InjectionPoint]:
    """Every place in ``request`` a payload can be injected (credentials excluded).

    * path / query: declared parameters (present or not) and undeclared query
      parameters already in the request;
    * header / cookie: declared, non-credential parameters;
    * body: JSON leaves as JSON pointers (``/user/email``, ``/items/0/id``,
      ``""`` for a scalar body), form and multipart field names, GraphQL
      variable leaves (pointer into ``variables``), XML leaf elements
      (``/request/name``) plus ``""`` for the whole raw body;
    * MCP tools: only the leaves of ``params.arguments``
      (``/params/arguments/city``), typed by the tool's ``inputSchema``.
    """
    auth = _auth_params(surface)
    points: list[InjectionPoint] = []
    seen: set[tuple[ParamLocation, str]] = set()

    def add(location: ParamLocation, name: str, json_type: str) -> None:
        key = (location, name)
        if key in seen or len(points) >= _MAX_POINTS:
            return
        seen.add(key)
        points.append(InjectionPoint(location=location, name=name, json_type=json_type))

    declared = {(p.location, p.name): p for p in endpoint.parameters}
    for name in request.path_params:
        add(
            ParamLocation.PATH,
            name,
            _param_type(declared.get((ParamLocation.PATH, name))),
        )
    for param in endpoint.params_in(ParamLocation.QUERY):
        if not _is_auth_param(ParamLocation.QUERY, param.name, auth):
            add(ParamLocation.QUERY, param.name, _param_type(param))
    for name, _value in request.query:
        if not _is_auth_param(ParamLocation.QUERY, name, auth):
            add(
                ParamLocation.QUERY,
                name,
                _param_type(declared.get((ParamLocation.QUERY, name))),
            )
    for location in (ParamLocation.HEADER, ParamLocation.COOKIE):
        for param in endpoint.params_in(location):
            if not _is_auth_param(location, param.name, auth):
                add(location, param.name, _param_type(param))

    body = request.body
    schema = endpoint.request_body.json_schema if endpoint.request_body else None
    if endpoint.mcp is not None:
        # Only the tool's arguments are attack surface; the JSON-RPC envelope
        # (method, tool name, id) is not. Pointers: /params/arguments/<field>.
        if endpoint.mcp.kind == "tool" and isinstance(body, JsonBody):
            params = body.value.get("params") if isinstance(body.value, dict) else None
            arguments = params.get("arguments") if isinstance(params, dict) else None
            if isinstance(arguments, dict):
                prefix = ["params", "arguments"]
                for tokens, json_type in _walk_json(
                    arguments, endpoint.mcp.input_schema, prefix, 0
                ):
                    if len(points) >= _MAX_POINTS:
                        break
                    if len(tokens) > len(prefix):
                        add(ParamLocation.BODY, join_pointer(tokens), json_type)
        return points
    if isinstance(body, JsonBody):
        for tokens, json_type in _walk_json(body.value, schema, [], 0):
            if len(points) >= _MAX_POINTS:
                break
            add(ParamLocation.BODY, join_pointer(tokens), json_type)
    elif isinstance(body, GraphQLBody):
        variables_schema = (
            endpoint.graphql.variables_schema if endpoint.graphql else None
        )
        for tokens, json_type in _walk_json(
            body.variables or {}, variables_schema, [], 0
        ):
            if len(points) >= _MAX_POINTS:
                break
            if tokens:
                add(ParamLocation.BODY, join_pointer(tokens), json_type)
    elif isinstance(body, FormBody):
        for name, _value in body.fields:
            add(
                ParamLocation.BODY, name, _leaf_type(schema, _form_tokens(name), _value)
            )
    elif isinstance(body, MultipartBody):
        for name, _value in body.fields:
            add(ParamLocation.BODY, name, _leaf_type(schema, [name], _value))
        for part in body.files:
            add(ParamLocation.BODY, part.field, "file")
    elif isinstance(body, RawBody):
        add(ParamLocation.BODY, "", "string")
        if "xml" in body.content_type.lower():
            for pointer, json_type in _xml_points(body.content):
                add(ParamLocation.BODY, pointer, json_type)
    return points


# --------------------------------------------------------------------------- inject


def _combine(original: Any, payload: Any, mode: InjectMode) -> str:
    if mode == "append":
        return to_text(original) + to_text(payload)
    return to_text(payload)


def _pointer_tokens(name: str) -> list[str]:
    """JSON pointer tokens of a body point; a bare name means a top-level member."""
    if name == "" or name.startswith("/"):
        return split_pointer(name)
    return [name]


def _inject_json(value: Any, pointer: str, payload: Any, mode: InjectMode) -> Any:
    tokens = _pointer_tokens(pointer)
    if mode == "append":
        try:
            original = resolve_pointer(value, tokens)
        except KeyError:
            original = ""
        payload = _combine(original, payload, mode)
    container = {} if value is None and tokens else value
    try:
        return set_pointer(container, tokens, payload)
    except KeyError as exc:
        raise ValueError(f"cannot inject at JSON pointer {pointer!r}: {exc}") from exc


def _replace_pair(
    pairs: list[tuple[str, str]], name: str, payload: Any, mode: InjectMode
) -> list[tuple[str, str]]:
    for index, (key, original) in enumerate(pairs):
        if key == name:
            pairs[index] = (key, _combine(original, payload, mode))
            return pairs
    pairs.append((name, to_text(payload)))
    return pairs


def _inject_xml(content: str, pointer: str, payload: Any, mode: InjectMode) -> str:
    if _declares_dtd(content):
        raise ValueError("refusing to re-parse an XML body that declares a DTD")
    try:
        # Safe: DTDs (and thus entities) are refused above; expat never fetches.
        root = ET.fromstring(content)  # noqa: S314
    except ET.ParseError as exc:
        raise ValueError(f"XML body cannot be parsed: {exc}") from exc
    tokens = split_pointer(pointer)
    if not tokens or tokens[0] != root.tag:
        raise ValueError(f"XML element {pointer!r} not found")
    element: ET.Element | None = root
    for tag in tokens[1:]:
        # Literal tag match: Element.find() would evaluate ElementPath syntax.
        element = (
            next((c for c in element if c.tag == tag), None)
            if element is not None
            else None
        )
    if element is None:
        raise ValueError(f"XML element {pointer!r} not found")
    element.text = _combine(element.text or "", payload, mode)
    declaration = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        if content.lstrip().startswith("<?xml")
        else ""
    )
    return declaration + ET.tostring(root, encoding="unicode")


def _inject_body(
    request: RequestSpec, name: str, payload: Any, mode: InjectMode
) -> None:
    body = request.body
    if body is None:
        body = (
            JsonBody(value=None) if name == "" or name.startswith("/") else FormBody()
        )
    elif isinstance(body, (FormBody, MultipartBody)) and name.startswith("/"):
        name = "/".join(split_pointer(name))  # tolerate "/field" for form fields
    if isinstance(body, JsonBody):
        body.value = _inject_json(body.value, name, payload, mode)
    elif isinstance(body, GraphQLBody):
        body.variables = _inject_json(body.variables or {}, name, payload, mode)
    elif isinstance(body, FormBody):
        body.fields = _replace_pair(body.fields, name, payload, mode)
    elif isinstance(body, MultipartBody):
        part = next((p for p in body.files if p.field == name), None)
        if part is not None:
            part.content = _combine(part.content, payload, mode)
        else:
            body.fields = _replace_pair(body.fields, name, payload, mode)
    elif isinstance(body, RawBody):
        if name == "":
            body.content = _combine(body.content, payload, mode)
        else:
            body.content = _inject_xml(body.content, name, payload, mode)
    request.body = body


def inject(
    request: RequestSpec,
    point: InjectionPoint,
    value: Any,
    *,
    mode: InjectMode = "replace",
) -> RequestSpec:
    """Return a copy of ``request`` with ``value`` placed at ``point``.

    Pure: ``request`` and ``value`` are deep-copied, never mutated.

    * ``replace`` puts the payload in place of the original value. JSON and
      GraphQL bodies receive the value as-is (objects stay objects); every
      other location receives its text form.
    * ``append`` concatenates the text of the original value and the payload
      (``"alice" + "'"``), for context-preserving payloads.

    A parameter missing from the request is added. Header names match
    case-insensitively.

    Raises:
        ValueError: the point cannot exist in this request (bad JSON pointer,
            missing XML element).
    """
    if mode not in ("replace", "append"):
        raise ValueError(f"unknown injection mode {mode!r}")
    new = request.model_copy(deep=True)
    payload = copy.deepcopy(value)
    name = point.name
    if point.location == ParamLocation.PATH:
        new.path_params[name] = _combine(new.path_params.get(name, ""), payload, mode)
    elif point.location == ParamLocation.QUERY:
        new.query = _replace_pair(new.query, name, payload, mode)
    elif point.location == ParamLocation.HEADER:
        existing = next((k for k in new.headers if k.lower() == name.lower()), None)
        if existing is not None:
            new.headers[existing] = _combine(new.headers[existing], payload, mode)
        else:
            new.headers[name] = to_text(payload)
    elif point.location == ParamLocation.COOKIE:
        new.cookies[name] = _combine(new.cookies.get(name, ""), payload, mode)
    else:
        _inject_body(new, name, payload, mode)
    return new


def point_value(request: RequestSpec, point: InjectionPoint) -> str | None:
    """The text of the value ``request`` carries at ``point`` (``None`` if absent).

    The read counterpart of :func:`inject` (what ``append`` mode extends):
    path / query / header / cookie values, JSON and GraphQL-variable members
    by pointer, form and multipart fields, and a whole raw body. XML elements
    are not read (``None``). Never raises.
    """
    name = point.name
    if point.location == ParamLocation.PATH:
        return request.path_params.get(name)
    if point.location == ParamLocation.QUERY:
        return next((v for k, v in request.query if k == name), None)
    if point.location == ParamLocation.HEADER:
        return next(
            (v for k, v in request.headers.items() if k.lower() == name.lower()), None
        )
    if point.location == ParamLocation.COOKIE:
        return request.cookies.get(name)
    body = request.body
    document: Any = None
    if isinstance(body, JsonBody):
        document = body.value
    elif isinstance(body, GraphQLBody):
        document = body.variables or {}
    elif isinstance(body, (FormBody, MultipartBody)):
        field = "/".join(split_pointer(name)) if name.startswith("/") else name
        return next((v for k, v in body.fields if k == field), None)
    elif isinstance(body, RawBody):
        return body.content if name == "" else None
    else:
        return None
    try:
        value = resolve_pointer(document, _pointer_tokens(name))
    except (KeyError, IndexError, TypeError, ValueError):
        return None
    return None if value is None else to_text(value)


# --------------------------------------------------------------------------- identities


def without_auth(request: RequestSpec) -> RequestSpec:
    """Copy of ``request`` sent with no credentials at all (``identity=None``).

    Explicit credentials are stripped as well: ``Authorization``,
    ``Proxy-Authorization`` and ``Cookie`` headers, plus headers, cookies and
    query parameters whose name looks like a credential (``X-API-Key``,
    ``session``, ``access_token``…).
    """
    new = request.model_copy(deep=True)
    new.identity = None
    new.headers = {
        k: v
        for k, v in new.headers.items()
        if k.lower() not in _AUTH_HEADERS and not is_secret_name(k)
    }
    new.cookies = {k: v for k, v in new.cookies.items() if not is_secret_name(k)}
    new.query = [(k, v) for k, v in new.query if not is_secret_name(k)]
    return new


def with_identity(request: RequestSpec, identity: str) -> RequestSpec:
    """Copy of ``request`` sent with the credentials of ``identity``."""
    if not isinstance(identity, str) or not identity.strip():
        raise ValueError("identity must be a non-empty string")
    new = request.model_copy(deep=True)
    new.identity = identity
    return new


__all__ = [
    "InjectMode",
    "body_example",
    "build_baseline_request",
    "inject",
    "injection_points",
    "is_create_mutation",
    "is_destructive",
    "point_value",
    "to_text",
    "to_xml",
    "with_identity",
    "without_auth",
    "writes_existing_object",
]
