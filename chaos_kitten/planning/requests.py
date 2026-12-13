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

from chaos_kitten.ingest.examples import example_for_schema, name_tokens
from chaos_kitten.ingest.jsonpointer import (
    join_pointer,
    resolve_pointer,
    set_pointer,
    split_pointer,
)
from chaos_kitten.ingest.postman import is_secret_name
from chaos_kitten.ingest.schemas import (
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
from chaos_kitten.models.surface import ApiSurface, Endpoint, Parameter, RequestBody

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
            if scheme.type == "apiKey" and scheme.location is not None and scheme.param_name:
                names.add((scheme.location, scheme.param_name.lower()))
    return names


def _is_auth_param(
    location: ParamLocation, name: str, auth: set[tuple[ParamLocation, str]]
) -> bool:
    lower = name.lower()
    if (location, lower) in auth:
        return True
    if location == ParamLocation.HEADER:
        return lower in _AUTH_HEADERS or lower in _NEVER_INJECT_HEADERS or is_secret_name(name)
    if location == ParamLocation.COOKIE:
        return is_secret_name(name)
    return False


def _serialize_query(param: Parameter, value: Any) -> list[tuple[str, str]]:
    schema = param.json_schema
    style = schema.get("x-style", "form")
    explode = schema.get("x-explode", style == "form")
    collection = schema.get("x-collection-format")
    if collection is not None:  # Swagger 2.0
        explode = collection == "multi"
        style = {"ssv": "spaceDelimited", "pipes": "pipeDelimited", "tsv": "tabDelimited"}.get(
            str(collection), "form"
        )
    name = param.name
    if isinstance(value, list):
        if explode:
            return [(name, to_text(v)) for v in value]
        sep = {"spaceDelimited": " ", "pipeDelimited": "|", "tabDelimited": "\t"}.get(str(style), ",")
        return [(name, sep.join(to_text(v) for v in value))]
    if isinstance(value, dict):
        if style == "deepObject":
            return [(f"{name}[{k}]", to_text(v)) for k, v in value.items()]
        if explode:
            return [(str(k), to_text(v)) for k, v in value.items()]
        return [(name, ",".join(f"{k},{to_text(v)}" for k, v in value.items()))]
    return [(name, to_text(value))]


def _simple_text(value: Any) -> str:
    """OpenAPI ``simple`` style (path and header parameters)."""
    if isinstance(value, list):
        return ",".join(to_text(v) for v in value)
    if isinstance(value, dict):
        return ",".join(f"{k},{to_text(v)}" for k, v in value.items())
    return to_text(value)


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


def _form_fields(value: Any) -> list[tuple[str, str]]:
    if not isinstance(value, dict):
        return []
    fields: list[tuple[str, str]] = []
    for key, item in value.items():
        if isinstance(item, list):
            fields.extend((str(key), to_text(v)) for v in item)
        else:
            fields.append((str(key), to_text(item)))
    return fields


def _multipart(value: Any, schema: dict[str, Any]) -> MultipartBody:
    props = object_properties(schema)
    fields: list[tuple[str, str]] = []
    files: list[FilePart] = []
    if not isinstance(value, dict):
        files.append(FilePart(field="file", filename="kitten.txt", content=_FILE_CONTENT, content_type="text/plain"))
        return MultipartBody(fields=fields, files=files)
    for key, item in value.items():
        prop = props.get(str(key), {})
        items_schema = prop.get("items") if isinstance(prop.get("items"), dict) else {}
        if is_binary(prop) or is_binary(items_schema):
            files.append(
                FilePart(field=str(key), filename="kitten.txt", content=_FILE_CONTENT, content_type="text/plain")
            )
        elif isinstance(item, list):
            fields.extend((str(key), to_text(v)) for v in item)
        else:
            fields.append((str(key), to_text(item)))
    return MultipartBody(fields=fields, files=files)


def _xml_name(name: str, fallback: str = "item") -> str:
    cleaned = _XML_NAME.sub("_", name) or fallback
    if not (cleaned[0].isalpha() or cleaned[0] == "_") or cleaned.lower().startswith("xml"):
        cleaned = "_" + cleaned
    return cleaned


def _xml_fill(element: ET.Element, value: Any, depth: int) -> None:
    if depth > _MAX_WALK_DEPTH:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, list):
                for entry in item:
                    _xml_fill(ET.SubElement(element, _xml_name(str(key))), entry, depth + 1)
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
    return '<?xml version="1.0" encoding="UTF-8"?>' + ET.tostring(element, encoding="unicode")


def _build_body(endpoint: Endpoint) -> tuple[Body | None, str | None]:
    """Return ``(body, explicit Content-Type header or None)``."""
    if endpoint.graphql is not None:
        variables = example_for_schema(endpoint.graphql.variables_schema)
        match = re.match(r"\s*(?:query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)", endpoint.graphql.document)
        return (
            GraphQLBody(
                query=endpoint.graphql.document,
                variables=variables if isinstance(variables, dict) and variables else None,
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
        return FormBody(fields=_form_fields(value)), None
    if body.is_multipart:
        return _multipart(value, body.json_schema), None
    if body.is_xml:
        xml_meta = body.json_schema.get("xml")
        root = xml_meta.get("name") if isinstance(xml_meta, dict) else None
        return RawBody(content=to_xml(value, str(root or "request")), content_type=media), None
    if is_binary(body.json_schema) or media == "application/octet-stream":
        return RawBody(content=_FILE_CONTENT, content_type=media), None
    if isinstance(value, (dict, list)):
        return RawBody(content=to_text(value), content_type=media), None
    return RawBody(content=to_text(value) if value is not None else "test", content_type=media), None


# --------------------------------------------------------------------------- safety

_DESTRUCTIVE_VERBS: Final = frozenset(
    {"delete", "remove", "destroy", "purge", "drop", "wipe", "erase", "truncate"}
)


def is_destructive(endpoint: Endpoint) -> bool:
    """Whether sending even a benign request may destroy server state.

    True for ``DELETE``, for GraphQL mutations named like ``deleteCat`` /
    ``removeUser``, and for REST write operations whose ``operationId`` starts
    with such a verb or whose last literal path segment is one
    (``POST /users/{id}/delete``).
    """
    if endpoint.method == "DELETE":
        return True
    if endpoint.graphql is not None:
        if endpoint.graphql.operation_type != "mutation":
            return False
        tokens = name_tokens(endpoint.graphql.field_name)
        return bool(tokens) and tokens[0] in _DESTRUCTIVE_VERBS
    if endpoint.method not in ("POST", "PUT", "PATCH"):
        return False
    op_tokens = name_tokens(endpoint.operation_id)
    if op_tokens and op_tokens[0] in _DESTRUCTIVE_VERBS:
        return True
    literal = [seg for seg in endpoint.path.split("/") if seg and not _TEMPLATE.search(seg)]
    return bool(literal) and literal[-1].lower() in _DESTRUCTIVE_VERBS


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

    The path is ``endpoint.base_path + endpoint.path`` (relative to the target).
    Requests for :func:`is_destructive` endpoints are marked ``destructive``
    (the executor blocks them unless destructive mode is on).
    """
    overrides = dict(path_values or {})
    auth = _auth_params(surface)

    path_params: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.PATH):
        if param.name in overrides:
            path_params[param.name] = str(overrides[param.name])
        else:
            path_params[param.name] = _simple_text(_param_value(param)) or "1"
    for name in _TEMPLATE.findall(endpoint.path):
        if name not in path_params:
            path_params[name] = str(overrides.get(name, "1"))

    query: list[tuple[str, str]] = []
    for param in endpoint.params_in(ParamLocation.QUERY):
        if _is_auth_param(ParamLocation.QUERY, param.name, auth):
            continue
        query.extend(_serialize_query(param, _param_value(param)))

    headers: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.HEADER):
        if _is_auth_param(ParamLocation.HEADER, param.name, auth):
            continue
        if param.required or _has_explicit_value(param):
            headers[param.name] = _simple_text(_param_value(param))

    cookies: dict[str, str] = {}
    for param in endpoint.params_in(ParamLocation.COOKIE):
        if _is_auth_param(ParamLocation.COOKIE, param.name, auth):
            continue
        if param.required or _has_explicit_value(param):
            cookies[param.name] = _simple_text(_param_value(param))

    body, content_type = _build_body(endpoint)
    if content_type:
        headers["Content-Type"] = content_type

    return RequestSpec(
        method=endpoint.method,
        path=(endpoint.base_path + endpoint.path) or "/",
        path_params=path_params,
        query=query,
        headers=headers,
        cookies=cookies,
        body=body,
        identity="default",
        destructive=is_destructive(endpoint),
        tags={"endpoint": endpoint.key},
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
            yield from _walk_json(item, _child_schema(schema, token), [*tokens, token], depth + 1)
    elif isinstance(value, list) and value:
        for index, item in enumerate(value[:_MAX_ARRAY_POINTS]):
            token = str(index)
            yield from _walk_json(item, _child_schema(schema, token), [*tokens, token], depth + 1)
    else:
        yield tokens, _schema_type(schema, value)


def _leaf_type(schema: dict[str, Any] | None, tokens: list[str], leaf: Any) -> str:
    """Type of the value at ``tokens`` (form/multipart fields: one token)."""
    sub = schema_at(schema, tokens) if schema else None
    return _schema_type(sub, leaf)


def _param_type(param: Parameter | None) -> str:
    if param is None:
        return "string"
    return primary_type(param.json_schema) or (
        declared_types(param.json_schema)[0] if declared_types(param.json_schema) else "string"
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
      (``/request/name``) plus ``""`` for the whole raw body.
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
        add(ParamLocation.PATH, name, _param_type(declared.get((ParamLocation.PATH, name))))
    for param in endpoint.params_in(ParamLocation.QUERY):
        if not _is_auth_param(ParamLocation.QUERY, param.name, auth):
            add(ParamLocation.QUERY, param.name, _param_type(param))
    for name, _value in request.query:
        if not _is_auth_param(ParamLocation.QUERY, name, auth):
            add(ParamLocation.QUERY, name, _param_type(declared.get((ParamLocation.QUERY, name))))
    for location in (ParamLocation.HEADER, ParamLocation.COOKIE):
        for param in endpoint.params_in(location):
            if not _is_auth_param(location, param.name, auth):
                add(location, param.name, _param_type(param))

    body = request.body
    schema = endpoint.request_body.json_schema if endpoint.request_body else None
    if isinstance(body, JsonBody):
        for tokens, json_type in _walk_json(body.value, schema, [], 0):
            if len(points) >= _MAX_POINTS:
                break
            add(ParamLocation.BODY, join_pointer(tokens), json_type)
    elif isinstance(body, GraphQLBody):
        variables_schema = endpoint.graphql.variables_schema if endpoint.graphql else None
        for tokens, json_type in _walk_json(body.variables or {}, variables_schema, [], 0):
            if len(points) >= _MAX_POINTS:
                break
            if tokens:
                add(ParamLocation.BODY, join_pointer(tokens), json_type)
    elif isinstance(body, FormBody):
        for name, _value in body.fields:
            add(ParamLocation.BODY, name, _leaf_type(schema, [name], _value))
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
        element = next((c for c in element if c.tag == tag), None) if element is not None else None
    if element is None:
        raise ValueError(f"XML element {pointer!r} not found")
    element.text = _combine(element.text or "", payload, mode)
    declaration = '<?xml version="1.0" encoding="UTF-8"?>' if content.lstrip().startswith("<?xml") else ""
    return declaration + ET.tostring(root, encoding="unicode")


def _inject_body(request: RequestSpec, name: str, payload: Any, mode: InjectMode) -> None:
    body = request.body
    if body is None:
        body = JsonBody(value=None) if name == "" or name.startswith("/") else FormBody()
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
    "is_destructive",
    "to_text",
    "to_xml",
    "with_identity",
    "without_auth",
]
