"""Postman Collection v2.0 / v2.1 -> :class:`~chaos_kitten.models.ApiSurface`.

Highlights:

* ``{{variables}}`` are resolved (environment > collection, several passes);
  Postman dynamic variables (``{{$guid}}``…) get deterministic stand-ins;
* auth is inherited request > folder > collection, ``noauth`` means public,
  and every auth type becomes a :class:`SecurityScheme`;
* **credentials are never stored**: ``Authorization``/``Cookie`` headers,
  secret-looking headers/query parameters (``X-API-Key``, ``token``…),
  variables marked ``secret`` or with secret-like names, and secret-looking
  values (JWTs, long random tokens, passwords in bodies) are dropped from
  examples. Secret-named headers/query parameters become ``apiKey`` schemes
  instead, so the scanner knows the endpoint is authenticated;
* the request URL is split into server + path: when the URL starts with a
  ``{{base_url}}``-style variable that holds an absolute URL, that value is the
  server (its path becomes ``Endpoint.base_path``); ``:param`` segments and
  unresolved ``{{var}}`` segments become ``{param}`` path parameters;
* bodies: raw JSON/XML/text, urlencoded, formdata (multipart with files),
  file, and GraphQL.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Mapping
from typing import Any, Final
from urllib.parse import parse_qsl, urlsplit

from chaos_kitten.ingest.errors import SpecError
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.schemas import infer_schema, object_properties
from chaos_kitten.ingest.servers import base_path_for, normalize_path
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.surface import (
    ApiSurface,
    Endpoint,
    GraphQLOperation,
    Parameter,
    RequestBody,
    SecurityScheme,
)

# Linear-time on hostile text: no quantifier competes with another (a lazy
# body between ``\s*`` runs was cubic on ``{{`` + 4 KB of spaces); callers
# strip the captured name.
_VAR: Final = re.compile(r"\{\{([^{}]{1,512})\}\}")
_SCHEME: Final = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
# Scheme (literal or templated) and authority of a raw URL: everything up to
# the first "/", "?" or "#" that is not part of "://".
_URL_HEAD: Final = re.compile(r"^(?:[^/?#]*://)?[^/?#]*")
_TEMPLATE_SEGMENT: Final = re.compile(r"\{[A-Za-z_][A-Za-z0-9_.-]*\}")
_MAX_DEPTH: Final = 32
_MAX_ITEMS: Final = 20_000
_MAX_PASSES: Final = 5
_MAX_TEXT: Final = 4_096
_MAX_BODY: Final = 1_048_576
_MAX_WARNINGS: Final = 500

_SECRET_TOKENS: Final = frozenset(
    {
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "session",
        "sessionid",
        "cookie",
        "jwt",
        "bearer",
        "signature",
        "otp",
        "totp",
        "pin",
    }
)
_SECRET_PAIRS: Final = (
    ("api", "key"),
    ("access", "key"),
    ("private", "key"),
    ("client", "secret"),
)
_CREDENTIAL_HEADERS: Final = frozenset(
    {"authorization", "proxy-authorization", "cookie"}
)
_SKIP_HEADERS: Final = frozenset(
    {"content-type", "content-length", "host", "accept-encoding"}
)
_SECRET_VALUE: Final = re.compile(
    r"^(?:Bearer|Basic|Token|Digest)\s+\S+"
    r"|^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*$"
    r"|^(?:sk|pk|rk|ghp|gho|xox[abpr]|AKIA)[A-Za-z0-9_-]{8,}"
    r"|^[A-Fa-f0-9]{32,}$"
    r"|^[A-Za-z0-9+/=_-]{40,}$",
    re.IGNORECASE,
)
_DYNAMIC: Final[dict[str, str]] = {
    "$guid": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "$randomuuid": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
    "$timestamp": "1700000000",
    "$isotimestamp": "2024-01-15T12:00:00Z",
    "$randomint": "42",
    "$randomemail": "kitten@example.com",
    "$randomexampleemail": "kitten@example.com",
    "$randomusername": "chaoskitten",
    "$randomfirstname": "Chaos",
    "$randomlastname": "Kitten",
    "$randomfullname": "Chaos Kitten",
    "$randomurl": "https://example.com/",
    "$randomphonenumber": "+15555550123",
    "$randomboolean": "false",
    "$randomword": "kitten",
}


def is_secret_name(name: str | None) -> bool:
    """True for names that conventionally hold credentials (``api_key``, ``X-Auth-Token``…)."""
    tokens = name_tokens(name)
    if not tokens:
        return False
    if any(t in _SECRET_TOKENS for t in tokens):
        return True
    joined = "".join(tokens)
    if joined in _SECRET_TOKENS:
        return True
    return any(a in tokens and b in tokens for a, b in _SECRET_PAIRS)


def looks_secret(value: Any) -> bool:
    """True for values that look like credentials (JWTs, bearer tokens, long random strings)."""
    return isinstance(value, str) and bool(_SECRET_VALUE.search(value.strip()))


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if isinstance(value, dict):
        value = value.get("content")
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _kv_list(raw: Any) -> list[dict[str, Any]]:
    """Postman key/value lists, skipping disabled and malformed entries."""
    if isinstance(raw, dict):  # v2.0 occasionally uses plain mappings
        return [{"key": k, "value": v} for k, v in raw.items()]
    if not isinstance(raw, list):
        return []
    out = []
    for entry in raw:
        if not isinstance(entry, dict) or entry.get("disabled") is True:
            continue
        if entry.get("enabled") is False:
            continue
        key = entry.get("key")
        if not isinstance(key, str) or not key.strip():
            continue
        out.append(entry)
    return out


class _Variables:
    """Variable store with secret tracking and multi-pass resolution."""

    def __init__(self, collection: Any, environment: Any) -> None:
        self.values: dict[str, str] = {}
        self.secret: set[str] = set()
        self._load(collection)
        env = environment.get("values") if isinstance(environment, dict) else None
        if env is not None:
            self._load(env)
        elif isinstance(environment, dict):
            self._load([{"key": k, "value": v} for k, v in environment.items()])

    def _load(self, raw: Any) -> None:
        for entry in _kv_list(raw):
            key = str(entry["key"]).strip()
            value = entry.get("value")
            self.values[key] = "" if value is None else str(value)
            if entry.get("type") == "secret" or is_secret_name(key):
                self.secret.add(key)
            else:
                self.secret.discard(key)

    def resolve(self, text: str, *, allow_secrets: bool = False) -> str:
        """Substitute ``{{vars}}``; unknown (or secret) variables are left in place."""

        def replace(match: re.Match[str]) -> str:
            name = match.group(1).strip()
            if name.lower() in _DYNAMIC:
                return _DYNAMIC[name.lower()]
            if name in self.values and (allow_secrets or name not in self.secret):
                return self.values[name]
            return match.group(0)

        for _ in range(_MAX_PASSES):
            new = _VAR.sub(replace, text)
            if new == text:
                break
            text = new
        return text

    def example(self, value: Any, name: str | None = None) -> Any:
        """Resolve a value for use as an example; ``None`` if secret or unresolved."""
        if value is None:
            return None
        text = self.resolve(str(value))
        if _VAR.search(text) or looks_secret(text) or is_secret_name(name):
            return None
        return text


class _PostmanParser:
    def __init__(
        self, doc: dict[str, Any], environment: Any, base_url: str | None
    ) -> None:
        self.doc = doc
        self.base_url = base_url
        self.vars = _Variables(doc.get("variable"), environment)
        self.warnings: list[str] = []
        self._warned: set[str] = set()
        self.schemes: dict[str, SecurityScheme] = {}
        self.endpoints: list[Endpoint] = []
        self.servers: list[str] = []
        self._seen: set[str] = set()
        self._count = 0

    def warn(self, message: str) -> None:
        if message in self._warned or len(self.warnings) >= _MAX_WARNINGS:
            return
        self._warned.add(message)
        self.warnings.append(message)

    # -- traversal --------------------------------------------------------------

    def parse(self) -> ApiSurface:
        info = _as_dict(self.doc.get("info"))
        items = self.doc.get("item")
        if not isinstance(items, list):
            raise SpecError("Postman collection has no 'item' list")
        self._walk(items, tags=[], auth=self.doc.get("auth"), depth=0)
        if not self.endpoints:
            self.warn("the collection contains no requests")
        return ApiSurface(
            title=_text(info.get("name"), 200),
            version=_text(info.get("version"), 100)
            if isinstance(info.get("version"), str)
            else None,
            spec_format="postman-2.1",
            servers=self.servers,
            endpoints=self.endpoints,
            security_schemes=self.schemes,
            global_security=self._security(self.doc.get("auth"), []),
            warnings=self.warnings,
        )

    def _walk(
        self, items: list[Any], *, tags: list[str], auth: Any, depth: int
    ) -> None:
        if depth > _MAX_DEPTH:
            self.warn(f"folders nested deeper than {_MAX_DEPTH} levels were ignored")
            return
        for item in items:
            if not isinstance(item, dict):
                continue
            self._count += 1
            if self._count > _MAX_ITEMS:
                self.warn(f"more than {_MAX_ITEMS} items; the rest were ignored")
                return
            name = _text(item.get("name"), 200)
            item_auth = auth if _inherits(item.get("auth")) else item.get("auth")
            if isinstance(item.get("item"), list):
                folder_tags = [*tags, name] if name else tags
                self._walk(
                    item["item"], tags=folder_tags, auth=item_auth, depth=depth + 1
                )
            elif "request" in item:
                try:
                    self._request(item, name, tags, item_auth)
                except (
                    Exception
                ) as exc:  # one broken request must not sink the collection
                    self.warn(
                        f"request {name or '?'!r} skipped ({type(exc).__name__}: {str(exc)[:200]})"
                    )

    # -- one request ------------------------------------------------------------

    def _request(
        self, item: dict[str, Any], name: str | None, tags: list[str], auth: Any
    ) -> None:
        request = item["request"]
        if isinstance(request, str):
            request = {"url": request, "method": "GET"}
        if not isinstance(request, dict):
            self.warn(f"request {name or '?'!r} is malformed; skipped")
            return
        method = str(request.get("method") or "GET").upper().strip()
        if not re.fullmatch(r"[A-Z]{3,10}", method):
            self.warn(f"request {name or '?'!r} has an invalid method; skipped")
            return
        if not _inherits(request.get("auth")):
            auth = request["auth"]

        server, path, query, path_examples = self._url(request.get("url"), name)
        if path is None:
            return
        extra_schemes: list[str] = []
        params: list[Parameter] = []
        for template_name in re.findall(r"\{([^{}/]+)\}", path):
            params.append(
                Parameter(
                    name=template_name,
                    location=ParamLocation.PATH,
                    required=True,
                    schema={"type": "string"},
                    example=path_examples.get(template_name),
                )
            )
        for key, value in query:
            if is_secret_name(key):
                extra_schemes.append(self._api_key_scheme(key, ParamLocation.QUERY))
                continue
            params.append(
                Parameter(
                    name=key,
                    location=ParamLocation.QUERY,
                    schema={"type": "string"},
                    example=self.vars.example(value, key),
                )
            )
        content_type: str | None = None
        for header in _kv_list(request.get("header")):
            key = str(header["key"]).strip()
            lower = key.lower()
            value = header.get("value")
            if lower == "content-type":
                content_type = (
                    self.vars.resolve(str(value or "")).split(";", 1)[0].strip().lower()
                )
                continue
            if lower in _SKIP_HEADERS:
                continue
            if lower in _CREDENTIAL_HEADERS:
                scheme = self._header_credential_scheme(lower, str(value or ""))
                if scheme:
                    extra_schemes.append(scheme)
                self.warn(
                    f"credential header {key!r} in {name or 'a request'!r} was not stored; "
                    "configure an auth identity instead"
                )
                continue
            if is_secret_name(key) or looks_secret(
                self.vars.resolve(str(value or ""), allow_secrets=True)
            ):
                extra_schemes.append(self._api_key_scheme(key, ParamLocation.HEADER))
                continue
            params.append(
                Parameter(
                    name=key,
                    location=ParamLocation.HEADER,
                    schema={"type": "string"},
                    example=self.vars.example(value, key),
                )
            )

        body, graphql = self._body(request.get("body"), content_type, name)
        endpoint = Endpoint(
            method="POST" if graphql is not None and method == "GET" else method,
            path=path,
            operation_id=None,
            summary=name,
            description=_text(request.get("description")),
            tags=[t for t in tags if t],
            parameters=params,
            request_body=body,
            response_codes=self._response_codes(item.get("response")),
            security=self._security(auth, extra_schemes),
            security_requirements=None,
            base_url=server,
            base_path=base_path_for(server, self.base_url) if server else "",
            graphql=graphql,
            source="postman-2.1",
        )
        if endpoint.security is not None:
            endpoint.security_requirements = [
                {n: [] for n in req} for req in endpoint.security
            ]
        if endpoint.key in self._seen:
            self.warn(f"duplicate request {endpoint.key!r}; kept the first one")
            return
        self._seen.add(endpoint.key)
        self.endpoints.append(endpoint)
        if server and server not in self.servers:
            self.servers.append(server)

    def _response_codes(self, responses: Any) -> list[str]:
        codes: list[str] = []
        if isinstance(responses, list):
            for response in responses:
                code = response.get("code") if isinstance(response, dict) else None
                if isinstance(code, int) and str(code) not in codes:
                    codes.append(str(code))
        return codes

    # -- URL --------------------------------------------------------------------

    def _url(
        self, url: Any, name: str | None
    ) -> tuple[str | None, str | None, list[tuple[str, str | None]], dict[str, Any]]:
        path_examples: dict[str, Any] = {}
        query: list[tuple[str, str | None]] = []
        raw: str | None = None
        if isinstance(url, str):
            raw = url
        elif isinstance(url, dict):
            raw = (
                url.get("raw")
                if isinstance(url.get("raw"), str)
                else self._raw_from_parts(url)
            )
            for var in _kv_list(url.get("variable")):
                path_examples[str(var["key"])] = self.vars.example(
                    var.get("value"), str(var["key"])
                )
            if isinstance(url.get("query"), list):
                for q in _kv_list(url["query"]):
                    value = q.get("value")
                    query.append((str(q["key"]), None if value is None else str(value)))
        if not raw or not raw.strip():
            self.warn(f"request {name or '?'!r} has no URL; skipped")
            return None, None, [], {}
        raw = raw.strip()[:_MAX_TEXT]

        split = self._split_server(raw, name)
        if split is None:
            return None, None, [], {}
        server, rest = split
        rest_path, _, rest_query = rest.partition("?")
        rest_query = rest_query.split("#", 1)[0]
        if not query and rest_query:
            query = [
                (k, v)
                for k, v in parse_qsl(
                    self.vars.resolve(rest_query), keep_blank_values=True
                )
            ]
        path = self._path(rest_path.split("#", 1)[0], name, path_examples)
        if server and self.base_url:
            server, path = self._rebase_hardcoded(server, path)
        return server, path, query, path_examples

    def _split_server(
        self, raw: str, name: str | None
    ) -> tuple[str | None, str] | None:
        """Split a raw Postman URL into ``(server or None, rest with path and query)``.

        Returns ``None`` (with a warning) for URLs that are not http(s).

        Only the head of the URL (scheme and authority, e.g. ``{{base_url}}``,
        ``https://{{host}}:8443`` or ``localhost:5000``) is resolved here; path
        variables stay in the rest so :meth:`_path` can turn identifiers into
        path parameters.

        * a head that is a single ``{{var}}`` holding an absolute URL is the
          server *including its path* (which becomes ``Endpoint.base_path``);
        * ``host:port`` without a scheme is http, as in Postman;
        * a head whose variables cannot be resolved names a host we do not
          know: it is dropped (the scan target supplies the host) instead of
          becoming a bogus path segment.
        """
        if raw.startswith("/"):
            return None, raw
        match = _URL_HEAD.match(raw)
        head = match.group(0) if match else ""
        after = raw[len(head) :]
        if not head.strip():
            return None, "/" + after.lstrip("/")
        resolved = self.vars.resolve(head).strip()
        unresolved = _VAR.search(resolved)
        if unresolved or not resolved:
            var_name = unresolved.group(1).strip() if unresolved else head.strip("{} ")
            self.warn(
                f"host variable {{{{{var_name}}}}} in {name or 'a request'!r} "
                "is not defined; using the scan target"
            )
            return None, "/" + after.lstrip("/")
        if resolved.startswith("/"):  # a variable holding a path prefix
            return None, resolved.rstrip("/") + after
        if not _SCHEME.match(resolved):
            resolved = "http://" + resolved  # Postman treats "host:port" as http
        if not _is_http_url(resolved):
            self.warn(f"request {name or '?'!r} does not use http(s); skipped")
            return None
        if _VAR.fullmatch(head.strip()):
            return resolved.rstrip("/"), after
        parts = urlsplit(resolved)
        server = f"{parts.scheme}://{parts.netloc}"
        return server, resolved[len(server) :] + after

    def _raw_from_parts(self, url: dict[str, Any]) -> str | None:
        host = url.get("host")
        host_text = ".".join(str(h) for h in host) if isinstance(host, list) else host
        path = url.get("path")
        segments = []
        if isinstance(path, list):
            for seg in path:
                segments.append(
                    str(seg.get("value", "")) if isinstance(seg, dict) else str(seg)
                )
        elif isinstance(path, str):
            segments = [path.strip("/")]
        if not isinstance(host_text, str) or not host_text:
            return "/" + "/".join(segments) if segments else None
        protocol = (
            url.get("protocol") if isinstance(url.get("protocol"), str) else "https"
        )
        port = f":{url['port']}" if url.get("port") else ""
        prefix = "" if host_text.startswith("{{") else f"{protocol}://"
        return f"{prefix}{host_text}{port}/" + "/".join(segments)

    def _path(
        self, raw_path: str, name: str | None, examples: dict[str, Any] | None = None
    ) -> str:
        """Normalize a Postman URL path into an OpenAPI-style template.

        ``:param`` segments and segments that are a single ``{{variable}}``
        become ``{param}`` path parameters (a resolved variable's value is
        recorded in ``examples``), so identifiers such as ``{{user_id}}`` stay
        attackable instead of being frozen into the path.
        """
        segments: list[str] = []
        for segment in raw_path.split("/"):
            if not segment:
                continue
            if segment.startswith(":") and len(segment) > 1:
                segments.append("{" + segment[1:] + "}")
                continue
            if _TEMPLATE_SEGMENT.fullmatch(segment):
                segments.append(segment)
                continue
            resolved = self.vars.resolve(segment)
            whole = _VAR.fullmatch(segment)
            if (
                whole
                and examples is not None
                and resolved
                and not _VAR.search(resolved)
            ):
                var = re.sub(r"[^A-Za-z0-9_.-]", "_", whole.group(1).strip())
                template = "{" + var + "}"
                if var and "/" not in resolved and template not in segments:
                    segments.append(template)
                    examples.setdefault(var, self.vars.example(resolved, var))
                    continue
            unresolved = _VAR.fullmatch(resolved)
            if unresolved:
                var = (
                    re.sub(r"[^A-Za-z0-9_.-]", "_", unresolved.group(1).strip())
                    or "param"
                )
                self.warn(
                    f"unresolved variable {{{{{unresolved.group(1)}}}}} in {name or 'a request'!r} "
                    f"became path parameter {{{var}}}"
                )
                segments.append("{" + var + "}")
            else:
                text = _VAR.sub("", resolved).strip("/")
                if text:
                    segments.append(text.replace("{", "%7B").replace("}", "%7D"))
        return "/" + "/".join(segments)

    def _rebase_hardcoded(self, server: str, path: str) -> tuple[str, str]:
        """Move a target path prefix from the request path into the server."""
        if not self.base_url:
            return server, path
        target = urlsplit(self.base_url)
        prefix = normalize_path(target.path)
        if (
            prefix
            and not normalize_path(urlsplit(server).path)
            and (path == prefix or path.startswith(prefix + "/"))
        ):
            return server + prefix, path[len(prefix) :] or "/"
        return server, path

    # -- auth -------------------------------------------------------------------

    def _register(self, scheme: SecurityScheme) -> str:
        existing = self.schemes.get(scheme.name)
        if existing is None:
            self.schemes[scheme.name] = scheme
        return scheme.name

    def _api_key_scheme(self, key: str, location: ParamLocation) -> str:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", key)
        return self._register(
            SecurityScheme(
                name=f"apiKey_{location.value}_{safe}",
                type="apiKey",
                location=location,
                param_name=key,
            )
        )

    def _header_credential_scheme(self, header: str, value: str) -> str | None:
        if header == "cookie":
            return None
        lowered = value.strip().lower()
        if lowered.startswith("bearer"):
            return self._register(
                SecurityScheme(name="bearerAuth", type="http", scheme="bearer")
            )
        if lowered.startswith("basic"):
            return self._register(
                SecurityScheme(name="basicAuth", type="http", scheme="basic")
            )
        if header == "authorization":
            return self._register(
                SecurityScheme(
                    name="authorizationHeader",
                    type="apiKey",
                    location=ParamLocation.HEADER,
                    param_name="Authorization",
                )
            )
        return None

    def _auth_scheme(self, auth: Any) -> str | bool | None:
        """Scheme name for a Postman auth object; ``False`` for ``noauth``; ``None`` if absent."""
        if not isinstance(auth, dict):
            return None
        kind = str(auth.get("type") or "").lower()
        if kind in ("", "inherit"):
            return None
        if kind == "noauth":
            return False
        if kind == "bearer":
            return self._register(
                SecurityScheme(name="bearerAuth", type="http", scheme="bearer")
            )
        if kind == "basic":
            return self._register(
                SecurityScheme(name="basicAuth", type="http", scheme="basic")
            )
        if kind == "apikey":
            attrs = _auth_attributes(auth.get("apikey"))
            key = str(attrs.get("key") or "X-API-Key")
            where = str(attrs.get("in") or "header").lower()
            location = ParamLocation.QUERY if where == "query" else ParamLocation.HEADER
            return self._api_key_scheme(key, location)
        if kind == "oauth2":
            return self._register(SecurityScheme(name="oauth2Auth", type="oauth2"))
        return self._register(
            SecurityScheme(
                name=f"{re.sub(r'[^a-z0-9]', '', kind)}Auth",
                type="http",
                scheme=kind[:40],
            )
        )

    def _security(self, auth: Any, extra: list[str]) -> list[list[str]] | None:
        """Effective requirement: ``[[schemes]]``, ``[]`` for noauth, ``None`` if unknown."""
        scheme = self._auth_scheme(auth)
        names = [*([scheme] if isinstance(scheme, str) else []), *extra]
        names = list(dict.fromkeys(names))
        if names:
            return [names]
        if scheme is False:
            return []
        return None

    # -- body -------------------------------------------------------------------

    def _body(
        self, body: Any, content_type: str | None, name: str | None
    ) -> tuple[RequestBody | None, GraphQLOperation | None]:
        if not isinstance(body, dict) or body.get("disabled") is True:
            return None, None
        mode = body.get("mode")
        if mode == "raw":
            return self._raw_body(body, content_type), None
        if mode in ("urlencoded", "formdata"):
            return self._form_body(body.get(mode), mode == "formdata"), None
        if mode == "file":
            return (
                RequestBody(
                    media_type=content_type or "application/octet-stream",
                    schema={"type": "string", "format": "binary"},
                    required=True,
                ),
                None,
            )
        if mode == "graphql":
            return None, self._graphql(body.get("graphql"), name)
        return None, None

    def _raw_body(
        self, body: dict[str, Any], content_type: str | None
    ) -> RequestBody | None:
        raw = body.get("raw")
        if not isinstance(raw, str) or not raw.strip():
            return None
        raw = raw[:_MAX_BODY]
        raw_opts = _as_dict(_as_dict(body.get("options")).get("raw"))
        language = str(raw_opts.get("language") or "").lower()
        resolved = self.vars.resolve(raw)
        is_json_type = content_type is not None and (
            content_type == "application/json" or content_type.endswith("+json")
        )
        if language == "json" or is_json_type or (not content_type and not language):
            parsed = _parse_json_template(resolved)
            if parsed is not _NOT_JSON:
                # The schema keeps every field (types only, no values); the
                # example drops secrets, so baselines regenerate those fields.
                return RequestBody(
                    media_type=content_type
                    if content_type and is_json_type
                    else "application/json",
                    schema=infer_schema(parsed, with_examples=False),
                    required=True,
                    example=_scrub(parsed),
                )
        media = content_type or {
            "xml": "application/xml",
            "html": "text/html",
            "javascript": "application/javascript",
        }.get(language, "text/plain")
        example = None if _VAR.search(resolved) or looks_secret(resolved) else resolved
        return RequestBody(
            media_type=media,
            schema={"type": "string"},
            required=True,
            example=example,
        )

    def _form_body(self, fields: Any, multipart: bool) -> RequestBody | None:
        properties: dict[str, Any] = {}
        has_file = False
        for field in _kv_list(fields):
            key = str(field["key"])
            if field.get("type") == "file":
                has_file = True
                properties[key] = {"type": "string", "format": "binary"}
                continue
            example = self.vars.example(field.get("value"), key)
            prop: dict[str, Any] = {"type": "string"}
            if example is not None:
                prop["example"] = example
            properties[key] = prop
        if not properties:
            return None
        media = (
            "multipart/form-data"
            if multipart or has_file
            else "application/x-www-form-urlencoded"
        )
        return RequestBody(
            media_type=media,
            schema={
                "type": "object",
                "properties": properties,
                "required": list(properties),
            },
            required=True,
        )

    def _graphql(self, raw: Any, name: str | None) -> GraphQLOperation | None:
        if not isinstance(raw, dict) or not isinstance(raw.get("query"), str):
            return None
        query = raw["query"][:_MAX_BODY]
        op_type, field = _graphql_root(query)
        if op_type is None or field is None:
            self.warn(f"GraphQL request {name or '?'!r} could not be parsed; skipped")
            return None
        variables: Any = raw.get("variables")
        if isinstance(variables, str) and variables.strip():
            parsed = _parse_json_template(self.vars.resolve(variables))
            variables = parsed if isinstance(parsed, dict) else {}
        variables = variables if isinstance(variables, dict) else {}
        schema = infer_schema(variables, with_examples=False)
        scrubbed = _scrub(variables)
        for key, prop in object_properties(schema).items():
            if (
                isinstance(scrubbed, dict)
                and key in scrubbed
                and not isinstance(scrubbed[key], (dict, list))
            ):
                prop["example"] = scrubbed[key]
        return GraphQLOperation(
            operation_type=op_type,
            field_name=field,
            document=query,
            variables_schema=schema,
        )


_NOT_JSON: Final = object()


def _parse_json_template(text: str) -> Any:
    """Parse JSON that may contain bare ``{{var}}`` placeholders (``{"id": {{id}}}``).

    Bare placeholders (outside JSON strings) become ``null``; placeholders
    inside strings are left untouched so they are recognisable later.
    """
    for candidate in (text, _null_bare_placeholders(text)):
        try:
            return json.loads(candidate)
        except (ValueError, RecursionError):
            continue
    return _NOT_JSON


def _null_bare_placeholders(text: str) -> str:
    out: list[str] = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        char = text[i]
        if in_string:
            out.append(char)
            if char == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if char == '"':
                in_string = False
            i += 1
            continue
        if char == '"':
            in_string = True
        elif text.startswith("{{", i):
            match = _VAR.match(text, i)
            if match:
                out.append("null")
                i = match.end()
                continue
        out.append(char)
        i += 1
    return "".join(out)


_DROP: Final = object()


def _scrub(value: Any, key: str | None = None, depth: int = 0) -> Any:
    """Copy of an example value without secrets or unresolved placeholders.

    Members whose name looks like a credential, credential-looking strings,
    ``null`` stand-ins for ``{{placeholders}}`` and strings still containing
    ``{{placeholders}}`` are *dropped* (not nulled): the request builder then
    generates a fresh benign value for them from the schema.
    """
    result = _scrub_value(value, key, depth)
    return None if result is _DROP else result


def _scrub_value(value: Any, key: str | None, depth: int) -> Any:
    if depth > _MAX_DEPTH or (key is not None and is_secret_name(key)):
        return _DROP
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            item = _scrub_value(v, str(k), depth + 1)
            if item is not _DROP:
                out[str(k)] = item
        return out
    if isinstance(value, list):
        return [
            item
            for v in value
            if (item := _scrub_value(v, None, depth + 1)) is not _DROP
        ]
    if value is None:
        return _DROP
    if isinstance(value, str) and (looks_secret(value) or _VAR.search(value)):
        return _DROP
    return value


def _inherits(auth: Any) -> bool:
    """True when an item's ``auth`` defers to its parent (absent, ``null``, ``inherit``)."""
    if auth is None:
        return True
    return (
        isinstance(auth, dict)
        and str(auth.get("type") or "inherit").lower() == "inherit"
    )


def _auth_attributes(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, list):
        return {
            str(e.get("key")): e.get("value")
            for e in raw
            if isinstance(e, dict) and isinstance(e.get("key"), str)
        }
    return {}


def _is_http_url(value: str) -> bool:
    parts = urlsplit(value.strip())
    return (
        parts.scheme in ("http", "https")
        and bool(parts.netloc)
        and "{{" not in parts.netloc
    )


def _graphql_root(query: str) -> tuple[Any, str | None]:
    """Operation type and first root field of a GraphQL document."""
    from graphql import GraphQLError, OperationDefinitionNode, parse
    from graphql.language import FieldNode

    try:
        document = parse(query, no_location=True, max_tokens=50_000)
    except (GraphQLError, RecursionError):
        return None, None
    for definition in document.definitions:
        if isinstance(definition, OperationDefinitionNode):
            op_type = definition.operation.value
            for selection in definition.selection_set.selections:
                if isinstance(selection, FieldNode):
                    return op_type, selection.name.value
    return None, None


def _is_postman_schema_url(schema: str) -> bool:
    """Whether ``schema`` is a schema URL on ``getpostman.com`` (or a subdomain)."""
    try:
        host = (urlsplit(schema.strip()).hostname or "").lower()
    except ValueError:
        return False
    return host == "getpostman.com" or host.endswith(".getpostman.com")


def is_postman_collection(doc: Mapping[str, Any]) -> bool:
    """Heuristic sniffing of a Postman collection document."""
    info = doc.get("info")
    if isinstance(info, dict):
        schema = info.get("schema")
        if isinstance(schema, str) and _is_postman_schema_url(schema):
            return True
        if "_postman_id" in info and isinstance(doc.get("item"), list):
            return True
    return False


def parse_postman(
    doc: dict[str, Any],
    *,
    environment: dict[str, Any] | None = None,
    base_url: str | None = None,
) -> ApiSurface:
    """Normalize a Postman v2.0/v2.1 collection into an :class:`ApiSurface`.

    Args:
        doc: The parsed collection.
        environment: A Postman environment export (``{"values": [...]}``) or a
            plain ``{name: value}`` mapping; overrides collection variables.
        base_url: The scan target, used to express request URLs as
            target-relative paths.

    Raises:
        SpecError: for non-collections and v1 collections.
    """
    if not isinstance(doc, dict):
        raise SpecError(
            f"Postman collection must be an object, got {type(doc).__name__}"
        )
    info = _as_dict(doc.get("info"))
    schema = str(info.get("schema") or "")
    if "requests" in doc and "item" not in doc:
        raise SpecError(
            "Postman collection v1 is not supported",
            hint="Export the collection as 'Collection v2.1' from Postman.",
        )
    if schema and _is_postman_schema_url(schema) and "/v2." not in schema:
        raise SpecError(f"unsupported Postman collection schema {schema[:120]!r}")
    return _PostmanParser(doc, environment, base_url).parse()


def iter_postman_requests(doc: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Yield every request item of a collection (helper for tooling and tests)."""
    stack: list[Any] = list(doc.get("item") or [])
    while stack:
        item = stack.pop(0)
        if isinstance(item, dict):
            if isinstance(item.get("item"), list):
                stack.extend(item["item"])
            elif "request" in item:
                yield item


__all__ = [
    "is_postman_collection",
    "is_secret_name",
    "iter_postman_requests",
    "looks_secret",
    "parse_postman",
]
