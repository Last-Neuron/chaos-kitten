"""OpenAPI 2.0 (Swagger), 3.0 and 3.1 -> :class:`~chaos_kitten.models.ApiSurface`.

One normalizer handles every version: Swagger 2.0 operations are upconverted
on the fly (``body``/``formData`` parameters become a request body chosen by
``consumes``, ``host``/``basePath``/``schemes`` become servers, swagger
parameter keywords become JSON Schemas, ``securityDefinitions`` become
security schemes).

Semantics implemented (see the test-suite for the acceptance list):

* path-level and operation-level parameters are merged by ``(name, in)`` with
  the operation winning; parameters without ``name``/``in`` are dropped with a
  warning; path parameters are always required and undeclared ``{templates}``
  get a synthesized string parameter;
* the *effective* security requirement is stored on each endpoint: the
  operation's ``security`` overrides the global one, ``[]`` means public and
  ``{}`` inside the list means optional;
* servers are resolved per operation (operation > path item > document),
  variables substituted, relative URLs resolved, and turned into a
  target-relative ``base_path``;
* every method including HEAD, OPTIONS and TRACE is kept;
* oddities become :attr:`ApiSurface.warnings`; only documents that are not
  OpenAPI at all raise :class:`SpecError`.

The parser never performs network I/O. Remote ``$ref`` targets are only used
when the caller passes them pre-fetched in ``remote_documents``.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import unquote

from chaos_kitten.ingest.errors import SpecError
from chaos_kitten.ingest.jsonpointer import escape_token, unescape_token
from chaos_kitten.ingest.refs import DISCRIMINATOR_VALUE_KEY, RefResolver, is_marker
from chaos_kitten.ingest.schemas import (
    BODY_ENCODING_KEY,
    PARAM_CONTENT_TYPE_KEY,
    NormalizeCache,
    normalize_schema,
    swagger_param_schema,
)
from chaos_kitten.ingest.servers import (
    base_path_for,
    pick_server,
    resolve_server_url,
    substitute_variables,
    swagger_servers,
)
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.surface import (
    ApiSurface,
    Endpoint,
    Parameter,
    RequestBody,
    SecurityScheme,
    SpecFormat,
)

log = logging.getLogger(__name__)

HTTP_METHODS: Final = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)
_IGNORED_HEADER_PARAMS: Final = frozenset({"accept", "content-type", "authorization"})
_PARAM_LOCATIONS: Final = {
    "path": ParamLocation.PATH,
    "query": ParamLocation.QUERY,
    "header": ParamLocation.HEADER,
    "cookie": ParamLocation.COOKIE,
}
_TEMPLATE_PARAM = re.compile(r"\{([^{}/]+)\}")
_BAD_PATH_CHARS = re.compile(r"[\x00-\x20\x7f]")
_MAX_ENDPOINTS: Final = 20_000
_MAX_TEXT: Final = 4_096
_MAX_TAGS: Final = 32
_MAX_WARNINGS: Final = 500
_XML_TYPES: Final = frozenset({"application/xml", "text/xml"})
_MAX_NAMED_SCHEMAS: Final = 10_000
_MAX_DISCRIMINATORS: Final = 20
_MAX_ENCODINGS: Final = 500
_FORM: Final = "application/x-www-form-urlencoded"
_MAX_INHERITANCE_DEPTH: Final = 8


# --------------------------------------------------------------------------- helpers


def _text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        value = str(value)
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def normalize_media_type(media_type: str) -> str:
    """Lower-case and drop parameters: ``Application/JSON; charset=x`` -> ``application/json``."""
    return media_type.split(";", 1)[0].strip().lower()


def media_rank(media_type: str) -> int:
    """Preference order used to pick the request body media type (lower is better)."""
    mt = normalize_media_type(media_type)
    if mt == "application/json":
        return 0
    if mt.endswith("+json") or mt == "text/json":
        return 1
    if mt == "application/x-www-form-urlencoded":
        return 2
    if mt.startswith("multipart/"):
        return 3
    if mt in _XML_TYPES or mt.endswith("+xml"):
        return 4
    if mt.startswith("text/"):
        return 5
    if mt == "*/*" or mt == "application/*":
        return 6
    return 7


def prefer_media(media_types: list[str]) -> str:
    """The most attack-friendly media type of a list (JSON first)."""
    return min(media_types, key=lambda mt: (media_rank(mt), media_types.index(mt)))


def detect_openapi_version(doc: Mapping[str, Any]) -> tuple[SpecFormat, list[str]]:
    """Return the spec format for an OpenAPI/Swagger document.

    Raises:
        SpecError: when the document is not OpenAPI or uses an unknown version.
    """
    warnings: list[str] = []
    swagger = doc.get("swagger")
    openapi = doc.get("openapi")
    if swagger is not None and openapi is None:
        version = str(swagger).strip()
        if version.startswith("2"):
            return "openapi-2.0", warnings
        raise SpecError(f"unsupported Swagger version {version[:20]!r} (expected 2.0)")
    if openapi is not None:
        version = str(openapi).strip()
        if version.startswith("3.0") or version == "3":
            return "openapi-3.0", warnings
        if version.startswith("3.1"):
            return "openapi-3.1", warnings
        if re.match(r"^3\.\d+", version):
            warnings.append(f"OpenAPI {version[:20]} parsed with OpenAPI 3.1 rules")
            return "openapi-3.1", warnings
        raise SpecError(
            f"unsupported OpenAPI version {version[:20]!r}",
            hint="Chaos Kitten understands OpenAPI 2.0 (Swagger), 3.0 and 3.1.",
        )
    if isinstance(doc.get("paths"), dict):
        warnings.append(
            "document has no 'openapi'/'swagger' version field; assuming OpenAPI 3.0"
        )
        return "openapi-3.0", warnings
    raise SpecError(
        "document is not an OpenAPI/Swagger specification (no 'openapi', 'swagger' or 'paths' key)"
    )


# --------------------------------------------------------------------------- parser


class _OpenAPIParser:
    def __init__(
        self,
        doc: dict[str, Any],
        *,
        source_dir: Path | None,
        base_url: str | None,
        source_url: str | None,
        remote_documents: Mapping[str, Any] | None,
    ) -> None:
        self.doc = doc
        self.base_url = base_url
        self.source_url = source_url
        self.spec_format, version_warnings = detect_openapi_version(doc)
        self.swagger = self.spec_format == "openapi-2.0"
        self.warnings: list[str] = list(version_warnings)
        self._warned: set[str] = set()
        self.resolver = RefResolver(
            doc,
            source_dir=source_dir,
            source_url=source_url,
            remote_documents=remote_documents,
        )
        self.schemes: dict[str, SecurityScheme] = {}
        self._normalized: NormalizeCache = {}

    # -- utilities --------------------------------------------------------------

    def warn(self, message: str) -> None:
        if message in self._warned or len(self.warnings) >= _MAX_WARNINGS:
            return
        self._warned.add(message)
        self.warnings.append(message)

    def resolve_dict(self, node: Any) -> dict[str, Any] | None:
        resolved = self.resolver.resolve(node)
        if not isinstance(resolved, dict) or is_marker(resolved):
            return None
        return resolved

    def schema(self, raw: Any) -> dict[str, Any]:
        """Dereferenced, normalized schema; the top level is a private copy.

        Nested sub-schemas may be shared with other endpoints (memoized
        ``$ref`` expansions): they must not be mutated.
        """
        if not isinstance(raw, dict):
            return {}
        result = normalize_schema(self.resolver.deref(raw), cache=self._normalized)
        return dict(result) if isinstance(result, dict) else {}

    # -- top level --------------------------------------------------------------

    def parse(self) -> ApiSurface:
        info = self.resolve_dict(self.doc.get("info")) or {}
        self._annotate_discriminators()
        self.schemes = self._security_schemes()
        global_security = self._security(self.doc.get("security"), "global security")
        doc_servers = self._doc_servers()
        endpoints = self._endpoints(doc_servers, global_security)
        webhooks = self.doc.get("webhooks")
        if isinstance(webhooks, dict) and webhooks:
            self.warn(f"{len(webhooks)} webhook(s) declared; webhooks are not scanned")
        for message in self.resolver.warnings:
            self.warn(message)
        return ApiSurface(
            title=_text(info.get("title"), 200),
            version=_text(info.get("version"), 100),
            spec_format=self.spec_format,
            servers=doc_servers,
            endpoints=endpoints,
            security_schemes=self.schemes,
            global_security=global_security[0] if global_security else None,
            warnings=self.warnings,
        )

    def _annotate_discriminators(self) -> None:
        """Record the discriminator value of every named schema of an ``allOf`` hierarchy.

        A ``discriminator`` on a base schema (OpenAPI 3 object form or the
        Swagger 2.0 string) selects the subtype by name, but ``$ref`` inlining
        loses schema names. Each named subtype is annotated with its
        ``mapping`` key (else its name); a base referenced directly gets its
        own mapping key, else the first mapping key, else its first subtype's
        value (the base itself is often abstract). Bases that use
        ``oneOf``/``anyOf`` are annotated per branch by the resolver instead.
        """
        prefix = "#/definitions/" if self.swagger else "#/components/schemas/"
        container = (
            self.doc.get("definitions")
            if self.swagger
            else (self.resolve_dict(self.doc.get("components")) or {}).get("schemas")
        )
        if not isinstance(container, dict):
            return
        schemas: dict[str, dict[str, Any]] = {}
        for name, raw in list(container.items())[:_MAX_NAMED_SCHEMAS]:
            node = self.resolve_dict(raw)
            if node is not None:
                schemas[str(name)] = node
        parents: dict[str, list[str]] = {}
        children: dict[str, list[str]] = {}
        for name, node in schemas.items():
            all_of = node.get("allOf")
            for part in all_of if isinstance(all_of, list) else []:
                ref = part.get("$ref") if isinstance(part, dict) else None
                parent = _named_ref(ref, prefix)
                if parent in schemas and parent != name:
                    parents.setdefault(name, []).append(parent)
                    children.setdefault(parent, []).append(name)

        def own_discriminator(name: str) -> dict[str, str] | None:
            """``{schema name: mapping key}`` of a usable discriminator base, else None."""
            node = schemas[name]
            raw = node.get("discriminator")
            if not raw or "oneOf" in node or "anyOf" in node:
                return None
            mapping: dict[str, str] = {}
            raw_mapping = raw.get("mapping") if isinstance(raw, dict) else None
            for key, target in (
                raw_mapping.items() if isinstance(raw_mapping, dict) else ()
            ):
                target_name = (
                    target
                    if isinstance(target, str)
                    and "/" not in target
                    and "#" not in target
                    else _named_ref(target, prefix)
                )
                if target_name is not None:
                    mapping.setdefault(target_name, str(key))
            return mapping

        annotations: dict[str, str] = {}
        for name in schemas:
            base, mapping = None, None
            frontier, seen = [name], {name}
            for _ in range(
                _MAX_INHERITANCE_DEPTH
            ):  # nearest ancestor with a discriminator
                next_frontier: list[str] = []
                for candidate in frontier:
                    found = own_discriminator(candidate)
                    if found is not None:
                        base, mapping = candidate, found
                        break
                    for parent in parents.get(candidate, []):
                        if parent not in seen:
                            seen.add(parent)
                            next_frontier.append(parent)
                if base is not None or not next_frontier:
                    break
                frontier = next_frontier
            if base is None or mapping is None:
                continue
            if name != base or name in mapping:
                annotations[name] = mapping.get(name, name)
            elif mapping:
                annotations[name] = next(iter(mapping.values()))
            else:
                subtype = next(iter(children.get(name, [])), None)
                annotations[name] = subtype if subtype is not None else name
        for name, value in annotations.items():
            self.resolver.annotate(
                prefix + escape_token(name), {DISCRIMINATOR_VALUE_KEY: value}
            )

    def _doc_servers(self) -> list[str]:
        if self.swagger:
            return swagger_servers(self.doc, base_url=self.base_url, warn=self.warn)
        return self._servers(self.doc.get("servers"))

    def _servers(self, raw: Any) -> list[str]:
        if not isinstance(raw, list):
            return []
        servers: list[str] = []
        for entry in raw[:20]:
            server = self.resolve_dict(entry)
            url = server.get("url") if server else None
            if not isinstance(url, str) or not url.strip():
                self.warn("ignoring a server entry without a 'url'")
                continue
            url = substitute_variables(
                url.strip(), server.get("variables") if server else {}, self.warn
            )
            resolved = resolve_server_url(
                url, base_url=self.base_url, source_url=self.source_url
            )
            if resolved not in servers:
                servers.append(resolved)
        return servers

    # -- security ---------------------------------------------------------------

    def _security_schemes(self) -> dict[str, SecurityScheme]:
        if self.swagger:
            raw = self.doc.get("securityDefinitions")
        else:
            components = self.resolve_dict(self.doc.get("components")) or {}
            raw = components.get("securitySchemes")
        if not isinstance(raw, dict):
            return {}
        schemes: dict[str, SecurityScheme] = {}
        for name, entry in raw.items():
            definition = self.resolve_dict(entry)
            scheme = self._scheme(str(name), definition) if definition else None
            if scheme is None:
                self.warn(
                    f"ignoring unsupported or invalid security scheme {str(name)[:80]!r}"
                )
                continue
            schemes[str(name)] = scheme
        return schemes

    def _scheme(self, name: str, d: dict[str, Any]) -> SecurityScheme | None:
        kind = d.get("type")
        description = _text(d.get("description"), 500)
        if kind == "basic":  # Swagger 2.0
            return SecurityScheme(
                name=name, type="http", scheme="basic", description=description
            )
        if kind == "http":
            scheme = d.get("scheme")
            return SecurityScheme(
                name=name,
                type="http",
                scheme=scheme.lower() if isinstance(scheme, str) else None,
                bearer_format=_text(d.get("bearerFormat"), 100),
                description=description,
            )
        if kind == "apiKey":
            location = _PARAM_LOCATIONS.get(str(d.get("in", "")).lower())
            param_name = d.get("name")
            if (
                location is None
                or location == ParamLocation.PATH
                or not isinstance(param_name, str)
            ):
                return None
            return SecurityScheme(
                name=name,
                type="apiKey",
                location=location,
                param_name=param_name,
                description=description,
            )
        if kind in ("oauth2", "openIdConnect", "mutualTLS"):
            return SecurityScheme(name=name, type=kind, description=description)
        return None

    def _security(
        self, raw: Any, where: str
    ) -> tuple[list[list[str]], list[dict[str, list[str]]]] | None:
        """Normalize a security requirement list; ``None`` when not declared."""
        if raw is None:
            return None
        if not isinstance(raw, list):
            self.warn(f"{where}: 'security' must be a list; ignored")
            return None
        sets: list[list[str]] = []
        requirements: list[dict[str, list[str]]] = []
        for entry in raw:
            if not isinstance(entry, dict):
                self.warn(f"{where}: ignoring a malformed security requirement")
                continue
            requirement: dict[str, list[str]] = {}
            for scheme_name, scopes in entry.items():
                name = str(scheme_name)
                if name not in self.schemes:
                    self.warn(
                        f"security requirement references unknown scheme {name[:80]!r}"
                    )
                requirement[name] = (
                    [str(s) for s in scopes if isinstance(s, (str, int))]
                    if isinstance(scopes, list)
                    else []
                )
            sets.append(list(requirement))
            requirements.append(requirement)
        if raw and not sets:
            return None  # never turn a broken requirement into "public"
        return sets, requirements

    # -- endpoints --------------------------------------------------------------

    def _endpoints(
        self,
        doc_servers: list[str],
        global_security: tuple[list[list[str]], list[dict[str, list[str]]]] | None,
    ) -> list[Endpoint]:
        paths = self.doc.get("paths")
        if paths is None:
            self.warn("the spec declares no paths")
            return []
        if not isinstance(paths, dict):
            self.warn("'paths' is not an object; no endpoints were read")
            return []
        endpoints: list[Endpoint] = []
        seen: set[str] = set()
        for raw_path, raw_item in paths.items():
            path = self._clean_path(str(raw_path))
            if path is None:
                continue
            item = self.resolve_dict(raw_item)
            if item is None:
                self.warn(f"path {path!r}: path item is not an object; skipped")
                continue
            path_servers = self._servers(item.get("servers")) or doc_servers
            for method in HTTP_METHODS:
                if method not in item:
                    continue
                if len(endpoints) >= _MAX_ENDPOINTS:
                    self.warn(
                        f"more than {_MAX_ENDPOINTS} operations; the rest were ignored"
                    )
                    return endpoints
                label = f"{method.upper()} {path}"
                try:
                    endpoint = self._endpoint(
                        path, method, item, path_servers, global_security
                    )
                except Exception as exc:  # one bad operation must not sink the spec
                    log.debug("skipping %s", label, exc_info=True)
                    self.warn(
                        f"{label}: skipped ({type(exc).__name__}: {str(exc)[:200]})"
                    )
                    continue
                if endpoint is None:
                    continue
                if endpoint.key in seen:
                    self.warn(
                        f"{label}: same method and path as an earlier operation; "
                        "this operation was skipped"
                    )
                    continue
                seen.add(endpoint.key)
                endpoints.append(endpoint)
        return endpoints

    def _clean_path(self, raw: str) -> str | None:
        """Validate a path key; a ``?k=v`` / ``#k=v`` operation discriminator is kept.

        RPC-style and AWS (APIs.guru) specs share one path between operations
        and tell them apart with a query or fragment (``/#Action=RunInstances``,
        ``/rpc?action=getUser``). It stays in the path key, so every operation
        keeps its own endpoint key, and becomes a pinned query parameter (see
        :func:`split_operation_path` and :meth:`_pin_discriminators`).
        """
        path = raw.strip()
        if not path or _BAD_PATH_CHARS.search(path):
            self.warn(f"ignoring path with invalid characters: {raw[:80]!r}")
            return None
        index = next((i for i, char in enumerate(path) if char in "?#"), len(path))
        pure, rest = path[:index], path[index:]
        if not pure.startswith("/"):
            pure = "/" + pure
        return pure + (rest if len(rest) > 1 else "")

    def _endpoint(
        self,
        path: str,
        method: str,
        item: dict[str, Any],
        path_servers: list[str],
        global_security: tuple[list[list[str]], list[dict[str, list[str]]]] | None,
    ) -> Endpoint | None:
        op = self.resolve_dict(item[method])
        label = f"{method.upper()} {path}"
        if op is None:
            self.warn(f"{label}: operation is not an object; skipped")
            return None
        params, body_param, form_params = self._parameters(
            item.get("parameters"), op.get("parameters"), label
        )
        pure_path, _separator, discriminators = split_operation_path(path)
        params = self._reconcile_path_params(pure_path, params, label)
        if discriminators:
            params = self._pin_discriminators(params, discriminators)
        if self.swagger:
            request_body = self._swagger_body(body_param, form_params, op, label)
        else:
            request_body = self._request_body(op.get("requestBody"), label)

        security = global_security
        if "security" in op:
            # A malformed operation-level requirement keeps the global one:
            # never let a broken declaration turn an endpoint public.
            security = self._security(op.get("security"), label) or global_security
        servers = (
            path_servers
            if self.swagger
            else (self._servers(op.get("servers")) or path_servers)
        )
        server = pick_server(servers, self.base_url)
        responses = op.get("responses")
        raw_tags = op.get("tags")
        tags: list[Any] = raw_tags if isinstance(raw_tags, list) else []
        return Endpoint(
            method=method.upper(),
            path=path,
            operation_id=_text(op.get("operationId"), 200),
            summary=_text(op.get("summary"), 500),
            description=_text(op.get("description")),
            tags=[t for t in (_text(tag, 100) for tag in tags[:_MAX_TAGS]) if t],
            parameters=params,
            request_body=request_body,
            response_codes=[str(code) for code in responses][:100]
            if isinstance(responses, dict)
            else [],
            security=security[0] if security is not None else None,
            security_requirements=security[1] if security is not None else None,
            base_url=server if server and "://" in server else None,
            base_path=base_path_for(server, self.base_url),
            deprecated=op.get("deprecated") is True,
            source=self.spec_format,
        )

    # -- parameters -------------------------------------------------------------

    def _parameters(
        self, path_level: Any, op_level: Any, label: str
    ) -> tuple[list[Parameter], dict[str, Any] | None, list[dict[str, Any]]]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for source in (path_level, op_level):
            if source is None:
                continue
            if not isinstance(source, list):
                self.warn(f"{label}: 'parameters' is not a list; ignored")
                continue
            for raw in source:
                param = self.resolve_dict(raw)
                if param is None:
                    self.warn(f"{label}: dropped an unresolvable parameter")
                    continue
                name, location = param.get("name"), param.get("in")
                if (
                    not isinstance(name, str)
                    or not name
                    or not isinstance(location, str)
                ):
                    self.warn(f"{label}: dropped a parameter without 'name'/'in'")
                    continue
                merged[(name, location.lower())] = param

        params: list[Parameter] = []
        body_param: dict[str, Any] | None = None
        form_params: list[dict[str, Any]] = []
        for (name, location), param in merged.items():
            if location == "body" and self.swagger:
                body_param = param
            elif location == "formdata" and self.swagger:
                form_params.append(param)
            elif location in _PARAM_LOCATIONS:
                if location == "header" and name.lower() in _IGNORED_HEADER_PARAMS:
                    continue
                params.append(self._parameter(name, _PARAM_LOCATIONS[location], param))
            else:
                self.warn(
                    f"{label}: dropped parameter {name[:80]!r} with unknown location {location!r}"
                )
        return params, body_param, form_params

    def _parameter(
        self, name: str, location: ParamLocation, p: dict[str, Any]
    ) -> Parameter:
        example = self._example(p)
        if self.swagger:
            schema = self.schema(swagger_param_schema(p))
        elif isinstance(p.get("schema"), dict):
            schema = self.schema(p["schema"])
        elif isinstance(p.get("content"), dict) and p["content"]:
            # ``content`` instead of ``schema``: the value is serialized as that
            # media type (``filter={"a":1}``), never exploded into style pairs.
            media_type = str(next(iter(p["content"])))
            media = self.resolve_dict(p["content"][media_type]) or {}
            schema = self.schema(media.get("schema"))
            schema[PARAM_CONTENT_TYPE_KEY] = normalize_media_type(media_type)
            if example is None:
                example = self._example(media)
        else:
            schema = {}
        for key in ("style", "explode", "allowReserved"):
            if key in p:
                schema[f"x-{key}"] = p[key]
        return Parameter(
            name=name,
            location=location,
            required=location == ParamLocation.PATH or p.get("required") is True,
            schema=schema,
            example=example,
            description=_text(p.get("description"), 1000),
        )

    def _example(self, container: dict[str, Any]) -> Any:
        """``example`` or the first ``examples`` entry (Example objects resolved)."""
        if "example" in container:
            return self.resolver.deref({"example": container["example"]})["example"]
        examples = container.get("examples")
        if isinstance(examples, dict):
            for entry in examples.values():
                example = self.resolve_dict(entry)
                if example is not None and "value" in example:
                    return self.resolver.deref({"example": example["value"]})["example"]
        return None

    def _reconcile_path_params(
        self, path: str, params: list[Parameter], label: str
    ) -> list[Parameter]:
        template = _TEMPLATE_PARAM.findall(path)
        declared = {p.name for p in params if p.location == ParamLocation.PATH}
        result: list[Parameter] = []
        for param in params:
            if param.location == ParamLocation.PATH and param.name not in template:
                self.warn(
                    f"{label}: path parameter {param.name[:80]!r} is not in the path; dropped"
                )
                continue
            result.append(param)
        for name in template:
            if name not in declared:
                self.warn(
                    f"{label}: path parameter {name[:80]!r} is not declared; assuming a string"
                )
                result.append(
                    Parameter(
                        name=name,
                        location=ParamLocation.PATH,
                        required=True,
                        schema={"type": "string"},
                    )
                )
                declared.add(name)
        return result

    @staticmethod
    def _pin_discriminators(
        params: list[Parameter], pairs: list[tuple[str, str]]
    ) -> list[Parameter]:
        """Pin the parameters a path-key discriminator (``#Action=X``) fixes.

        A declared query/header/cookie parameter of that name gets the value
        as its (required) example; otherwise a required query parameter
        restricted to that value is added.
        """
        result = list(params)
        for name, value in pairs:
            for index, param in enumerate(result):
                same_name = (
                    param.name.lower() == name.lower()
                    if param.location == ParamLocation.HEADER
                    else param.name == name
                )
                if param.location != ParamLocation.PATH and same_name:
                    result[index] = param.model_copy(
                        update={"required": True, "example": value}
                    )
                    break
            else:
                result.append(
                    Parameter(
                        name=name,
                        location=ParamLocation.QUERY,
                        required=True,
                        schema={"type": "string", "enum": [value]},
                        example=value,
                    )
                )
        return result

    # -- request bodies ---------------------------------------------------------

    def _request_body(self, raw: Any, label: str) -> RequestBody | None:
        if raw is None:
            return None
        body = self.resolve_dict(raw)
        if body is None:
            self.warn(f"{label}: request body could not be resolved")
            return None
        content = body.get("content")
        if not isinstance(content, dict) or not content:
            return None
        media_types = [str(mt) for mt in content]
        preferred = prefer_media(media_types)
        media = self.resolve_dict(content[preferred]) or {}
        normalized = normalize_media_type(preferred)
        schema = self.schema(media.get("schema"))
        encoding = self._encoding(media.get("encoding"))
        if encoding and (normalized.startswith("multipart/") or normalized == _FORM):
            schema[BODY_ENCODING_KEY] = encoding
        return RequestBody(
            media_type=normalized,
            schema=schema,
            required=body.get("required") is True,
            example=self._example(media),
            alternative_media_types=_unique(
                normalize_media_type(mt) for mt in media_types if mt != preferred
            ),
        )

    def _encoding(self, raw: Any) -> dict[str, dict[str, Any]]:
        """The Encoding Object map of a form/multipart body, sanitized.

        Kept per property: ``style`` / ``explode`` / ``allowReserved`` (how a
        urlencoded value is serialized, e.g. Stripe's ``deepObject``) and
        ``contentType`` (multipart part type, or JSON text for a form field).
        """
        if not isinstance(raw, dict):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for name, entry in list(raw.items())[:_MAX_ENCODINGS]:
            entry = self.resolve_dict(entry)
            if entry is None:
                continue
            kept: dict[str, Any] = {}
            if isinstance(entry.get("style"), str):
                kept["style"] = entry["style"]
            for flag in ("explode", "allowReserved"):
                if isinstance(entry.get(flag), bool):
                    kept[flag] = entry[flag]
            if (
                isinstance(entry.get("contentType"), str)
                and entry["contentType"].strip()
            ):
                kept["contentType"] = entry["contentType"].strip()[:200]
            if kept:
                out[str(name)] = kept
        return out

    def _consumes(self, op: dict[str, Any]) -> list[str]:
        raw = (
            op.get("consumes")
            if isinstance(op.get("consumes"), list)
            else self.doc.get("consumes")
        )
        if not isinstance(raw, list):
            return []
        return _unique(
            normalize_media_type(str(mt)) for mt in raw if isinstance(mt, str)
        )

    def _swagger_body(
        self,
        body_param: dict[str, Any] | None,
        form_params: list[dict[str, Any]],
        op: dict[str, Any],
        label: str,
    ) -> RequestBody | None:
        consumes = self._consumes(op)
        if body_param is not None:
            if form_params:
                self.warn(
                    f"{label}: both 'body' and 'formData' parameters; using 'body'"
                )
            body_types = [
                mt for mt in consumes if media_rank(mt) not in (2, 3)
            ] or consumes
            media = prefer_media(body_types) if body_types else "application/json"
            example = None
            x_examples = body_param.get("x-examples")
            if isinstance(x_examples, dict) and x_examples:
                example = x_examples.get(media, next(iter(x_examples.values())))
            return RequestBody(
                media_type=media,
                schema=self.schema(body_param.get("schema")),
                required=body_param.get("required") is True,
                example=example,
                alternative_media_types=[mt for mt in consumes if mt != media],
            )
        if not form_params:
            return None
        has_file = any(p.get("type") == "file" for p in form_params)
        if has_file or any(mt.startswith("multipart/") for mt in consumes):
            media = "multipart/form-data"
        else:
            media = "application/x-www-form-urlencoded"
        properties: dict[str, Any] = {}
        required: list[str] = []
        for param in form_params:
            name = str(param["name"])
            prop = self.schema(swagger_param_schema(param))
            description = _text(param.get("description"), 1000)
            if description:
                prop["description"] = description
            properties[name] = prop
            if param.get("required") is True:
                required.append(name)
        schema: dict[str, Any] = {"type": "object", "properties": properties}
        if required:
            schema["required"] = required
        return RequestBody(
            media_type=media,
            schema=schema,
            required=bool(required),
            alternative_media_types=[mt for mt in consumes if mt != media],
        )


def split_operation_path(path: str) -> tuple[str, str, list[tuple[str, str]]]:
    """Split a path key into ``(path, "?" | "#" | "", discriminator pairs)``.

    ``/#Action=RunInstances`` gives ``("/", "#", [("Action", "RunInstances")])``
    and ``/rpc?action=get&v=2`` gives ``("/rpc", "?", [("action", "get"), ("v", "2")])``.
    Pairs without ``=`` or with an empty name are ignored (a bare ``#section``
    still distinguishes the key but pins nothing).
    """
    index = min((i for i in (path.find("?"), path.find("#")) if i >= 0), default=-1)
    if index < 0:
        return path, "", []
    pairs: list[tuple[str, str]] = []
    for chunk in path[index + 1 :].replace("#", "&").split("&")[:_MAX_DISCRIMINATORS]:
        name, sep, value = chunk.partition("=")
        name, value = unquote(name).strip(), unquote(value)
        if sep and name and not _TEMPLATE_PARAM.search(chunk):
            pairs.append((name, value))
    return path[:index], path[index], pairs


def _named_ref(ref: Any, prefix: str) -> str | None:
    """``Cat`` for ``#/components/schemas/Cat`` (``prefix`` = the named-schema container)."""
    if not isinstance(ref, str) or not ref.startswith(prefix):
        return None
    rest = unquote(ref[len(prefix) :])
    return unescape_token(rest) if rest and "/" not in rest else None


def _unique(values: Any) -> list[str]:
    out: list[str] = []
    for value in values:
        if value not in out:
            out.append(value)
    return out


def parse_openapi(
    doc: dict[str, Any],
    *,
    source_dir: Path | None = None,
    base_url: str | None = None,
    source_url: str | None = None,
    remote_documents: Mapping[str, Any] | None = None,
) -> ApiSurface:
    """Normalize an OpenAPI 2.0 / 3.0 / 3.1 document into an :class:`ApiSurface`.

    Synchronous and side-effect free apart from reading ``$ref``'d files
    inside ``source_dir``; it never touches the network.

    Args:
        doc: The parsed document (see :func:`~chaos_kitten.ingest.loader.safe_load_document`).
        source_dir: Directory of the spec file. Relative/file ``$ref``s are
            confined to it; ``None`` refuses all file references.
        base_url: The scan target. Used to resolve relative server URLs and to
            express server paths as target-relative ``Endpoint.base_path``.
        source_url: Where the document came from (``https://…`` or
            ``file://…``); relative references are resolved against it.
        remote_documents: Remote ``$ref`` targets pre-fetched by the caller
            (only when remote references were explicitly allowed).

    Raises:
        SpecError: if ``doc`` is not an OpenAPI/Swagger document.
    """
    if not isinstance(doc, dict):
        raise SpecError(f"OpenAPI document must be an object, got {type(doc).__name__}")
    parser = _OpenAPIParser(
        doc,
        source_dir=source_dir,
        base_url=base_url,
        source_url=source_url,
        remote_documents=remote_documents,
    )
    return parser.parse()


__all__ = [
    "HTTP_METHODS",
    "detect_openapi_version",
    "media_rank",
    "normalize_media_type",
    "parse_openapi",
    "prefer_media",
    "split_operation_path",
]
