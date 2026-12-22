"""Request guards and response hardening, as plain ASGI middleware.

* :class:`SecurityHeadersMiddleware` (outermost) adds the security headers to
  every response — including error responses — and turns unhandled
  exceptions into a generic ``500`` envelope (never a traceback).
* :class:`GuardMiddleware` (innermost) rejects, in this order:

  1. unexpected ``Host`` headers (DNS rebinding) → ``400``;
  2. ``/api`` requests without the bearer token (when one is configured) →
     ``401``. ``/api/v1/health`` is public. Checked before any body is read,
     so anonymous clients cannot make the server buffer. The event stream
     still accepts ``?token=`` for backwards compatibility with
     ``EventSource`` clients; that is **deprecated** (tokens in URLs end up
     in browser history and proxy logs; the dashboard reads the stream with
     ``fetch()`` and the ``Authorization`` header) and may be removed in a
     future major version;
  3. oversized request bodies → ``413``;
  4. cross-site state-changing requests (``Origin`` neither this server nor
     an allowed CORS origin) → ``403``.

Pure ASGI (not ``BaseHTTPMiddleware``) so streaming responses (SSE) pass
through untouched.
"""

from __future__ import annotations

import hmac
import logging
import re
from collections.abc import MutableMapping
from typing import Any, Final
from urllib.parse import unquote_plus, urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from chaos_kitten.reporting.html import report_script_digest
from chaos_kitten.server.errors import error_response
from chaos_kitten.server.settings import ServerSettings

logger = logging.getLogger(__name__)

#: Content-Security-Policy for the dashboard SPA and every API response.
#:
#: ``script-src`` also allows exactly the HTML report's inline script (by
#: hash): the dashboard opens a report in an ``about:blank`` pop-up whose
#: sandboxed ``srcdoc`` frame inherits this policy, on top of the report's own
#: ``<meta>`` policy. Any other inline script stays blocked. ``font-src`` allows
#: ``data:`` for the same reason: the report carries its typeface inside.
CONTENT_SECURITY_POLICY: Final = (
    "default-src 'self'; "
    f"script-src 'self' 'sha256-{report_script_digest()}'; "
    "img-src 'self' data:; font-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
    "form-action 'self'; object-src 'none'"
)

#: Headers set on every response unless the endpoint already set them.
SECURITY_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("x-frame-options", "DENY"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()"),
)

#: Paths that never need the API token.
PUBLIC_API_PATHS: Final = frozenset({"/api/v1/health"})

#: The only route that accepts the token as a query parameter (deprecated).
SSE_PATH_RE: Final = re.compile(r"^/api/v1/scans/[^/]+/events$")

_UNSAFE_METHODS: Final = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_DEFAULT_PORTS: Final = {"http": 80, "https": 443, "ws": 80, "wss": 443}


def is_api_path(path: str) -> bool:
    return path == "/api" or path.startswith("/api/")


def split_host_header(value: str) -> tuple[str, int | None] | None:
    """``"example.com:8080"`` → ``("example.com", 8080)``; ``None`` if malformed."""
    raw = value.strip()
    if not raw or any(c in raw for c in "/\\@ \t?#"):
        return None
    try:
        parts = urlsplit(f"//{raw}")
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    return host.lower().rstrip("."), port


def _origin_key(scheme: str, host: str, port: int | None) -> tuple[str, int | None]:
    return host.lower().rstrip("."), port if port is not None else _DEFAULT_PORTS.get(
        scheme
    )


def bearer_token(headers: Headers) -> str | None:
    """The token of an ``Authorization: Bearer <token>`` header, if any."""
    value = headers.get("authorization")
    if not value:
        return None
    scheme, _, token = value.strip().partition(" ")
    if scheme.lower() != "bearer":
        return None
    token = token.strip()
    return token or None


def tokens_match(provided: str | None, expected: str) -> bool:
    """Constant-time token comparison."""
    if provided is None:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


async def _send_error(
    scope: Scope,
    receive: Receive,
    send: Send,
    status: int,
    message: str,
    *,
    code: str | None = None,
) -> None:
    response = error_response(status, message, code=code)
    await response(scope, receive, send)


class SecurityHeadersMiddleware:
    """Add :data:`SECURITY_HEADERS` to every HTTP response; mask unhandled errors."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False
        api = is_api_path(scope.get("path", ""))

        async def send_with_headers(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS:
                    if name not in headers:
                        headers[name] = value
                if api and "cache-control" not in headers:
                    headers["cache-control"] = "no-store"
            await send(message)

        try:
            await self.app(scope, receive, send_with_headers)
        except Exception:
            logger.exception(
                "unhandled error in %s %s", scope.get("method"), scope.get("path")
            )
            if started:
                return  # too late for an error response; the connection is dropped
            await _send_error(
                scope,
                receive,
                send_with_headers,
                500,
                "The server hit an internal error. The details are in the server log.",
                code="internal",
            )


class GuardMiddleware:
    """Host, body-size, cross-site and authentication checks (see the module docstring)."""

    def __init__(self, app: ASGIApp, *, settings: ServerSettings) -> None:
        self.app = app
        self.settings = settings
        self._token = settings.token_value
        self._trusted_hosts = settings.trusted_host_names()
        self._cors_origins = frozenset(settings.cors_origins)
        self._max_body = settings.max_body_bytes
        self._warned_query_token = False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        path: str = scope.get("path", "")
        method: str = scope.get("method", "GET").upper()

        host = split_host_header(headers.get("host", ""))
        if self._trusted_hosts is not None and (
            host is None or host[0].strip("[]") not in self._trusted_hosts
        ):
            await _send_error(
                scope,
                receive,
                send,
                400,
                "Unexpected Host header. Open the dashboard via http://127.0.0.1 or "
                "http://localhost, or start the server with a token.",
                code="bad_request",
            )
            return

        if is_api_path(path):
            if (
                self._token is not None
                and path not in PUBLIC_API_PATHS
                and not self._authorized(scope, headers, path)
            ):
                await _send_error(
                    scope,
                    receive,
                    send,
                    401,
                    "A valid API token is required (Authorization: Bearer <token>).",
                    code="unauthorized",
                )
                return

            length = headers.get("content-length")
            if length is not None:
                try:
                    too_big = int(length) > self._max_body
                except ValueError:
                    await _send_error(
                        scope, receive, send, 400, "Invalid Content-Length header."
                    )
                    return
                if too_big:
                    await self._too_large(scope, receive, send)
                    return
            elif method in _UNSAFE_METHODS:
                body = await self._buffer_body(receive)
                if body is None:
                    await self._too_large(scope, receive, send)
                    return
                receive = _replay(body, receive)

            if method in _UNSAFE_METHODS and not self._origin_allowed(headers, host):
                await _send_error(
                    scope,
                    receive,
                    send,
                    403,
                    "Cross-site request refused: the Origin is not this server.",
                    code="forbidden",
                )
                return

        await self.app(scope, receive, send)

    # -------------------------------------------------------------- helpers

    async def _too_large(self, scope: Scope, receive: Receive, send: Send) -> None:
        limit_mib = self._max_body / (1024 * 1024)
        await _send_error(
            scope,
            receive,
            send,
            413,
            f"The request body is too large (limit {limit_mib:.0f} MiB).",
            code="payload_too_large",
        )

    async def _buffer_body(self, receive: Receive) -> bytes | None:
        """Read a body of unknown length; ``None`` once it exceeds the limit."""
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self._max_body:
                return None
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        return b"".join(chunks)

    def _origin_allowed(
        self, headers: Headers, host: tuple[str, int | None] | None
    ) -> bool:
        origin = headers.get("origin")
        if origin is None:
            return True  # not a browser cross-site request (curl, scripts, same-origin GET)
        origin = origin.strip().rstrip("/")
        if origin.lower() == "null" or host is None:
            return False
        if origin.lower() in self._cors_origins:
            return True
        try:
            parts = urlsplit(origin)
            o_host, o_port = parts.hostname, parts.port
        except ValueError:
            return False
        if not o_host or parts.scheme not in ("http", "https"):
            return False
        origin_key = _origin_key(parts.scheme, o_host, o_port)
        # The scheme the browser used may differ from ours behind a TLS proxy,
        # so compare host and port, taking the default port from the Origin.
        host_key = (
            host[0].strip("[]"),
            host[1] if host[1] is not None else origin_key[1],
        )
        return (origin_key[0].strip("[]"), origin_key[1]) == host_key

    def _authorized(self, scope: Scope, headers: Headers, path: str) -> bool:
        expected = self._token
        assert expected is not None
        if tokens_match(bearer_token(headers), expected):
            return True
        if SSE_PATH_RE.match(path):
            value = query_token(scope.get("query_string", b""))
            if value is not None:
                ok = tokens_match(value, expected)
                if ok and not self._warned_query_token:
                    self._warned_query_token = True
                    logger.warning(
                        "a client sent the API token as ?token= (deprecated; tokens "
                        "in URLs leak into history and logs): send "
                        "'Authorization: Bearer <token>' instead"
                    )
                return ok
        return False


def query_token(query_string: bytes) -> str | None:
    """The value of the first ``token`` query parameter, or ``None``.

    The parameter *name* must be spelled literally (``token``): a
    percent-encoded name such as ``%74oken`` is not accepted, so every query
    that can authenticate is one the access-log filter
    (:func:`chaos_kitten.server.runner.mask_query_token`) recognises. The
    value is percent-decoded.
    """
    query = query_string.decode("latin-1")
    for part in query.split("&"):
        name, sep, value = part.partition("=")
        if name == "token" and sep:
            return unquote_plus(value)
    return None


def _replay(body: bytes, receive: Receive) -> Receive:
    """A ``receive`` that first yields the buffered body, then defers to ``receive``."""
    sent = False

    async def replay() -> MutableMapping[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return await receive()

    return replay


__all__ = [
    "CONTENT_SECURITY_POLICY",
    "PUBLIC_API_PATHS",
    "SECURITY_HEADERS",
    "SSE_PATH_RE",
    "GuardMiddleware",
    "SecurityHeadersMiddleware",
    "bearer_token",
    "is_api_path",
    "query_token",
    "split_host_header",
    "tokens_match",
]
