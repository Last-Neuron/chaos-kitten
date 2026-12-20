"""Safety policy: the destructive-action guard, request budget and time limit.

:class:`SafetyPolicy` answers three questions for the executor:

1. *May this request be sent at all?* (:meth:`SafetyPolicy.check`)

   * ``exclude_paths`` globs are never touched (``/logout``, ``/admin/*``,
     ``*/delete*``). Matching is case-insensitive and also runs against the
     percent-decoded, dot-segment-normalised path so ``/api/../LOG%4fUT``
     cannot sneak past ``/logout``.
   * Unless ``destructive_mode`` is on: ``DELETE`` (and ``PURGE``) requests,
     specs flagged ``destructive=True`` and *method-override* tricks are
     blocked — in any carrier: override headers, the query (also one written
     into the path), form/multipart fields and JSON/GraphQL bodies
     (``X-HTTP-Method-Override: DELETE``, ``?_method=DELETE``,
     ``{"_method": "DELETE"}``). The headers and query of the request as
     sent, after ``target.headers`` and credentials are added, are checked
     again (:meth:`SafetyPolicy.check_wire`).

   * Unless ``destructive_mode`` is on: MCP ``tools/call`` requests (JSON-RPC,
     also inside batches and raw bodies) are blocked unless the tool was
     registered read-only for that MCP endpoint — the same scheme, host,
     effective port and path (:meth:`SafetyPolicy.register_mcp_tool`) — so a
     tool listed read-only by one server never makes a same-named tool of
     another server callable. Unknown tools fail closed; ``initialize`` and
     ``tools/list`` are never affected. Redirect hops that keep the body are
     checked again against their new URL.

2. *Is there budget left?* (:meth:`SafetyPolicy.try_reserve`) — the
   ``max_requests`` budget counts every request put on the wire (retries and
   redirect hops included) and is reserved atomically (all-or-nothing for
   bursts).

3. *Is there time left?* (:meth:`SafetyPolicy.check_time`) — ``max_duration``
   seconds since :meth:`SafetyPolicy.start`.

``dry_run`` is exposed for the executor, which then builds and audits requests
without sending them.
"""

from __future__ import annotations

import fnmatch
import json
import re
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, unquote_plus, urlsplit

import httpx

from chaos_kitten.config.schema import ChaosKittenConfig, SafetyConfig
from chaos_kitten.http.scope import origin_of
from chaos_kitten.models.http import (
    ErrorKind,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestSpec,
)

#: Methods that destroy data and are blocked unless destructive mode is on.
DESTRUCTIVE_METHODS = frozenset({"DELETE", "PURGE"})

#: Headers/parameters commonly honoured as HTTP method overrides.
METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-http-method", "x-method-override"}
)
METHOD_OVERRIDE_PARAMS = frozenset(
    {
        "_method",  # Rails, Laravel, Symfony, Express method-override
        "_httpmethod",  # Salesforce
        "x-http-method-override",  # Google APIs, ASP.NET handlers (as a parameter)
        "x-http-method",
        "x-method-override",
    }
)
#: Raw bodies/queries larger than this are only inspected up to this size.
_MAX_SCAN_CHARS = 1024 * 1024

#: Reason given when an MCP tool call is refused in non-destructive mode.
MCP_STATE_REASON = "mcp tool may change state; use --allow-destructive"


@dataclass(frozen=True)
class SafetyDecision:
    """Outcome of a safety check; ``kind`` is set when the request is refused."""

    allowed: bool
    reason: str = ""
    kind: ErrorKind | None = None

    def __bool__(self) -> bool:
        return self.allowed


ALLOW = SafetyDecision(True)


def remove_dot_segments(path: str) -> str:
    """RFC 3986 §5.2.4 dot-segment removal (what most servers do before routing)."""
    out: list[str] = []
    segments = path.split("/")
    for i, seg in enumerate(segments):
        if seg == ".":
            if i == len(segments) - 1:
                out.append("")
            continue
        if seg == "..":
            if len(out) > 1:
                out.pop()
            if i == len(segments) - 1:
                out.append("")
            continue
        out.append(seg)
    result = "/".join(out)
    if path.startswith("/") and not result.startswith("/"):
        result = "/" + result
    return result


def path_candidates(paths: Iterable[str]) -> set[str]:
    """Normalised spellings of ``paths`` used for exclude-glob matching."""
    out: set[str] = set()
    for p in paths:
        if not p:
            continue
        p = p.split("?", 1)[0].split("#", 1)[0]
        decoded = p
        for _ in range(3):  # tolerate double/triple encoding
            nxt = unquote(decoded)
            if nxt == decoded:
                break
            decoded = nxt
        for variant in (p, decoded, remove_dot_segments(decoded)):
            v = variant.lower()
            if not v.startswith("/"):
                v = "/" + v
            out.add(v)
            stripped = v.rstrip("/")
            out.add(stripped or "/")
    return out


def _normalize_pattern(pattern: str) -> str:
    p = pattern.strip().lower()
    if p and not p.startswith(("/", "*")):
        p = "/" + p
    return p


class SafetyPolicy:
    """Destructive guard + request budget + time limit (one per scan)."""

    def __init__(
        self,
        *,
        destructive_mode: bool = False,
        exclude_paths: Sequence[str] = (),
        max_requests: int | None = None,
        max_duration: float | None = None,
        dry_run: bool = False,
        base_url: str | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_requests is not None and max_requests < 0:
            raise ValueError("max_requests must be >= 0")
        #: Origin relative MCP endpoints (``/mcp``) resolve against.
        self.base_origin = _origin(base_url) if base_url else None
        self.destructive_mode = destructive_mode
        self.exclude_paths = tuple(
            p for p in (_normalize_pattern(x) for x in exclude_paths) if p
        )
        self.max_requests = max_requests
        self.max_duration = max_duration
        self.dry_run = dry_run
        self._clock = clock
        self._used = 0
        self._started: float | None = None
        # (origin, normalised MCP endpoint path, tool name) -> may be called
        # safely. The origin is "" for a relative endpoint registered without
        # a base URL (it then applies to the target's origin only).
        self._mcp_tools: dict[tuple[str, str, str], bool] = {}

    @classmethod
    def from_config(
        cls,
        config: ChaosKittenConfig | SafetyConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> SafetyPolicy:
        safety = config.safety if isinstance(config, ChaosKittenConfig) else config
        base_url = (
            config.target.base_url if isinstance(config, ChaosKittenConfig) else None
        )
        return cls(
            destructive_mode=safety.destructive_mode,
            exclude_paths=safety.exclude_paths,
            max_requests=safety.max_requests,
            max_duration=safety.max_duration,
            dry_run=safety.dry_run,
            base_url=base_url,
            clock=clock,
        )

    # ------------------------------------------------------------------ rules

    def check(
        self,
        spec: RequestSpec,
        *,
        method: str | None = None,
        paths: Iterable[str] = (),
        query: str | None = None,
        origin: str | None = None,
    ) -> SafetyDecision:
        """Apply the exclude/destructive rules to ``spec``.

        ``paths`` are additional spellings of the request path (rendered path,
        full URL path) checked against ``exclude_paths`` besides ``spec.path``;
        ``query`` is the raw query string of the final URL (inspected for
        method overrides together with every other carrier); ``origin`` is
        the ``scheme://host:port`` the request goes to (MCP tool registry).
        """
        all_paths = [spec.path, *paths]
        decision = self.check_path(all_paths)
        if not decision.allowed:
            return decision
        if self.destructive_mode:
            return ALLOW
        decision = self.check_mcp_call(spec, all_paths, origin=origin)
        if not decision.allowed:
            return decision
        verb = (method or spec.method).strip().upper()
        if verb in DESTRUCTIVE_METHODS:
            return SafetyDecision(
                False,
                f"{verb} is blocked in non-destructive mode (use --allow-destructive)",
                ErrorKind.SAFETY_BLOCKED,
            )
        if spec.destructive:
            return SafetyDecision(
                False,
                "request is marked destructive; blocked in non-destructive mode",
                ErrorKind.SAFETY_BLOCKED,
            )
        override = _method_override(spec, query)
        if override in DESTRUCTIVE_METHODS:
            return _override_refused(override)
        return ALLOW

    def check_wire(
        self, headers: Iterable[tuple[str, str]], query: str
    ) -> SafetyDecision:
        """Re-check method overrides on a request as it goes on the wire.

        :meth:`check` sees the request the scan built; ``target.headers`` and
        the identity's credentials (headers, query parameters) are added
        later. ``headers`` are the final headers and ``query`` the final raw
        query string, so an override carried by a credential or a configured
        header is refused too.
        """
        if self.destructive_mode:
            return ALLOW
        carried = [
            v for n, v in headers if n.strip().lower() in METHOD_OVERRIDE_HEADERS
        ]
        carried += [v for k, v in _form_pairs(query) if _is_override_param(k)]
        for value in carried:
            method = destructive_override(value)
            if method is not None:
                return _override_refused(method)
        return ALLOW

    def check_path(self, paths: Iterable[str]) -> SafetyDecision:
        """Refuse paths matching ``exclude_paths`` (used for redirect hops too)."""
        if not self.exclude_paths:
            return ALLOW
        candidates = path_candidates(paths)
        for pattern in self.exclude_paths:
            for cand in candidates:
                if fnmatch.fnmatchcase(cand, pattern):
                    return SafetyDecision(
                        False,
                        f"path matches exclude pattern {pattern!r}",
                        ErrorKind.SAFETY_BLOCKED,
                    )
        return ALLOW

    # -------------------------------------------------------------------- MCP

    def register_mcp_tool(self, endpoint: str, name: str, *, read_only: bool) -> None:
        """Declare whether MCP tool ``name`` at ``endpoint`` may be called safely.

        ``endpoint`` is the MCP endpoint path (resolved against the target's
        origin) or an absolute URL; the registration holds for that scheme,
        host, effective port and path only. ``read_only`` should be true only
        for tools annotated ``readOnlyHint: true``, not ``destructiveHint:
        true`` and not named like a state change. A tool registered both ways
        on the same endpoint stays refused.
        """
        origin, path = self._split_endpoint(endpoint)
        for candidate in path_candidates([path]):
            key = (origin, candidate, name)
            self._mcp_tools[key] = self._mcp_tools.get(key, True) and read_only

    def _split_endpoint(self, endpoint: str) -> tuple[str, str]:
        """``(origin, path)`` of an MCP endpoint path or absolute URL."""
        if "://" in endpoint:
            origin = _origin(endpoint)
            if origin is not None:
                return origin, urlsplit(endpoint).path or "/"
        return self.base_origin or "", endpoint

    def _origins(self, spec: RequestSpec, origin: str | None) -> set[str]:
        """Registry origins a request to ``origin`` may use."""
        if origin is None and "://" in spec.path:
            origin = _origin(spec.path)
        if origin is None:
            origin = self.base_origin
        if origin is None:
            return {""}
        if self.base_origin is None or origin == self.base_origin:
            return {origin, ""}
        return {origin}

    def check_mcp_call(
        self,
        spec: RequestSpec,
        paths: Iterable[str] = (),
        *,
        origin: str | None = None,
    ) -> SafetyDecision:
        """Refuse MCP ``tools/call`` requests for tools not registered read-only.

        Applies to JSON-RPC bodies (a request object or a batch, as
        :class:`JsonBody` or raw JSON text) whatever the path, so a
        ``tools/call`` can never reach an unregistered tool. The tool must be
        registered for the request's origin (``origin``, else the origin of an
        absolute ``spec.path``, else the target's) and one of its path
        spellings. Raw bodies that cannot be parsed but mention ``tools/call``
        are refused (fail closed). Destructive mode is handled by
        :meth:`check`, not here.
        """
        calls = _mcp_tool_calls(spec)
        if not calls:
            return ALLOW
        spellings = [spec.path, *paths]
        if "://" in spec.path:
            spellings.append(urlsplit(spec.path).path or "/")
        candidates = path_candidates(spellings)
        origins = self._origins(spec, origin)
        for name in calls:
            verdicts = (
                {
                    self._mcp_tools.get((org, cand, name))
                    for org in origins
                    for cand in candidates
                }
                if name is not None
                else {None}
            )
            if True not in verdicts or False in verdicts:
                shown = "(unnamed)" if name is None else repr(name[:80])
                return SafetyDecision(
                    False,
                    f"MCP tool {shown}: {MCP_STATE_REASON}",
                    ErrorKind.SAFETY_BLOCKED,
                )
        return ALLOW

    def check_redirect(
        self, spec: RequestSpec, paths: Iterable[str], *, origin: str, keeps_body: bool
    ) -> SafetyDecision:
        """The rules for one redirect hop of ``spec``.

        ``exclude_paths`` always apply; a hop that re-sends the body (307/308,
        or a 301/302 of anything but POST) is also re-checked as an MCP tool
        call against its new URL, so a redirect cannot carry a ``tools/call``
        to a server where the tool was never registered read-only.
        """
        paths = list(paths)
        decision = self.check_path(paths)
        if not decision.allowed or not keeps_body or self.destructive_mode:
            return decision
        return self.check_mcp_call(
            spec.model_copy(update={"path": paths[0] if paths else spec.path}),
            paths,
            origin=origin,
        )

    # ----------------------------------------------------------------- budget

    def start(self) -> None:
        """Start the ``max_duration`` clock (idempotent)."""
        if self._started is None:
            self._started = self._clock()

    @property
    def elapsed(self) -> float:
        return 0.0 if self._started is None else self._clock() - self._started

    def check_time(self) -> SafetyDecision:
        if (
            self.max_duration is not None
            and self._started is not None
            and self.elapsed >= self.max_duration
        ):
            return SafetyDecision(
                False,
                f"scan time limit of {self.max_duration:g}s reached",
                ErrorKind.BUDGET_EXHAUSTED,
            )
        return ALLOW

    @property
    def used(self) -> int:
        """Requests charged to the budget so far."""
        return self._used

    @property
    def remaining(self) -> int | None:
        return (
            None
            if self.max_requests is None
            else max(0, self.max_requests - self._used)
        )

    @property
    def exhausted(self) -> bool:
        return self.max_requests is not None and self._used >= self.max_requests

    def try_reserve(self, n: int = 1) -> bool:
        """Atomically charge ``n`` requests to the budget (all or nothing).

        Safe under asyncio because it never awaits between check and update.
        """
        if n < 0:
            raise ValueError("n must be >= 0")
        if self.max_requests is not None and self._used + n > self.max_requests:
            return False
        self._used += n
        return True

    def budget_decision(self) -> SafetyDecision:
        return SafetyDecision(
            False,
            f"request budget of {self.max_requests} exhausted",
            ErrorKind.BUDGET_EXHAUSTED,
        )


def _origin(url: str) -> str | None:
    """``scheme://host:port`` of an absolute URL (``None`` if it cannot be parsed)."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, TypeError, ValueError):
        return None
    if not parsed.scheme or not parsed.host:
        return None
    try:
        return origin_of(parsed)
    except (ValueError, UnicodeError):
        return None


def _override_refused(method: str) -> SafetyDecision:
    return SafetyDecision(
        False,
        f"method override to {method} is blocked in non-destructive mode",
        ErrorKind.SAFETY_BLOCKED,
    )


def _is_override_param(name: object) -> bool:
    key = str(name).strip().lower()
    return (
        key in METHOD_OVERRIDE_PARAMS
        or unquote_plus(key).strip() in METHOD_OVERRIDE_PARAMS
    )


def is_method_override_name(name: str) -> bool:
    """Whether ``name`` is a method-override carrier as a header or parameter.

    Used to refuse credentials named like an override
    (``X-HTTP-Method-Override``, ``_method``, ...): a credential with such a
    name would turn every request it is attached to into another method.
    """
    return name.strip().lower() in METHOD_OVERRIDE_HEADERS or _is_override_param(name)


def _override_values(value: object) -> list[str]:
    """Upper-cased method tokens of an override value.

    ``"DELETE, GET"`` yields both tokens: Express ``method-override`` uses the
    first comma-separated value, other frameworks the whole value.
    """
    if not isinstance(value, str):
        return []
    return value[:256].upper().replace(",", " ").split()


def destructive_override(value: object) -> str | None:
    """The destructive method (``DELETE``, ``PURGE``) an override value asks for."""
    for token in _override_values(value):
        if token in DESTRUCTIVE_METHODS:
            return token
    return None


_PART_NAME = re.compile(r"""(?:^|[;\s])name\s*=\s*["']?([^"';\s]*)""", re.IGNORECASE)


def _multipart_pairs(text: str) -> list[tuple[str, str]]:
    """``(name, first value line)`` of each part of a raw multipart body.

    A single linear pass over the lines: a ``Content-Disposition`` line
    names the part, the first line after the following blank line is its
    value.
    """
    pairs: list[tuple[str, str]] = []
    name: str | None = None
    in_headers = False
    for line in text[:_MAX_SCAN_CHARS].splitlines():
        stripped = line.strip()
        if in_headers:
            in_headers = bool(stripped)  # a blank line ends the part headers
            continue
        if name is not None:
            pairs.append((name, stripped))
            name = None
            continue
        if stripped[:20].lower() == "content-disposition:":
            match = _PART_NAME.search(stripped, 20)
            if match:
                name, in_headers = match.group(1), True
    return pairs


def _form_pairs(text: str) -> list[tuple[str, str]]:
    try:
        return parse_qsl(text[:_MAX_SCAN_CHARS], keep_blank_values=True)
    except ValueError:  # pragma: no cover - parse_qsl is lenient
        return []


def _json_keys(value: object) -> list[tuple[str, object]]:
    """Top-level (and one nested level of) object members: frameworks merge them."""
    pairs: list[tuple[str, object]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            pairs.append((str(key), item))
            if isinstance(item, dict):
                pairs.extend((str(k), v) for k, v in item.items())
    return pairs


def _tool_call_names(value: object) -> list[str | None]:
    """Tool names of the ``tools/call`` messages in a JSON-RPC value.

    ``None`` stands for a call whose tool name is missing or not a string.
    """
    items = value if isinstance(value, list) else [value]
    names: list[str | None] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        method = item.get("method")
        if not isinstance(method, str) or method.strip().casefold() != "tools/call":
            continue
        params = item.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        names.append(name if isinstance(name, str) else None)
    return names


def _mcp_tool_calls(spec: RequestSpec) -> list[str | None]:
    body = spec.body
    if isinstance(body, JsonBody):
        return _tool_call_names(body.value)
    if isinstance(body, RawBody):
        content = body.content
        if "tools/call" not in content.casefold():
            return []
        if len(content) > _MAX_SCAN_CHARS:
            return [None]
        try:
            names = _tool_call_names(json.loads(content))
        except (ValueError, RecursionError):
            return [None]
        # Mentions tools/call in a way we could not attribute: fail closed.
        return names or [None]
    return []


def method_overrides(spec: RequestSpec, *, query: str | None = None) -> list[str]:
    """Every method-override value carried by ``spec`` (upper-cased).

    Looks at all override headers, the query (``spec.query``, a query string
    inside ``spec.path`` and the final URL's raw ``query``), form, multipart,
    JSON and GraphQL-variable bodies, and raw form/JSON bodies — the carriers
    Rails (``Rack::MethodOverride``), Laravel, Symfony, Express
    ``method-override`` and ASP.NET honour.
    """
    found: list[str] = []
    for name, value in spec.headers.items():
        if name.strip().lower() in METHOD_OVERRIDE_HEADERS:
            found += _override_values(value)
    pairs: list[tuple[str, object]] = list(spec.query)
    _path, sep, path_query = spec.path.partition("?")
    if sep:
        pairs += _form_pairs(path_query.split("#", 1)[0])
    if query:
        pairs += _form_pairs(query)
    body = spec.body
    if isinstance(body, (FormBody, MultipartBody)):
        pairs += body.fields
    elif isinstance(body, JsonBody):
        pairs += _json_keys(body.value)
    elif isinstance(body, GraphQLBody):
        pairs += _json_keys(body.variables)
    elif isinstance(body, RawBody):
        # Whatever the declared media type (servers configured with a
        # catch-all body parser read any of these): fail closed.
        content = body.content[:_MAX_SCAN_CHARS]
        if content.lstrip()[:1] == "{":
            try:
                pairs += _json_keys(json.loads(content))
            except (ValueError, RecursionError):
                pass
        if "content-disposition" in content.lower():
            pairs += _multipart_pairs(content)
        pairs += _form_pairs(content)
    for key, item in pairs:
        if _is_override_param(key):
            found += _override_values(item)
    return found


def _method_override(spec: RequestSpec, query: str | None = None) -> str | None:
    """The first destructive override, else the first override (or ``None``)."""
    found = method_overrides(spec, query=query)
    for value in found:
        if value in DESTRUCTIVE_METHODS:
            return value
    return found[0] if found else None


__all__ = [
    "DESTRUCTIVE_METHODS",
    "MCP_STATE_REASON",
    "METHOD_OVERRIDE_HEADERS",
    "METHOD_OVERRIDE_PARAMS",
    "SafetyDecision",
    "SafetyPolicy",
    "destructive_override",
    "is_method_override_name",
    "method_overrides",
    "path_candidates",
    "remove_dot_segments",
]
