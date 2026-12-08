"""Mapping of transport exceptions to :class:`~chaos_kitten.models.http.ErrorKind`.

Only *transport* failures are mapped; anything else (a bug in our code or in an
injected transport) is left to propagate. ``maybe_delivered`` tells the retry
policy whether the target may already have processed the request.

=================================  ======================  ===============
exception                          kind                    maybe delivered
=================================  ======================  ===============
ConnectTimeout, PoolTimeout        TIMEOUT                 no
ReadTimeout, WriteTimeout          TIMEOUT                 yes
total deadline (asyncio timeout)   TIMEOUT                 yes
ConnectError caused by SSL/TLS     TLS                     no
ConnectError                       CONNECT                 no
ProxyError                         PROXY                   no
LocalProtocolError                 INVALID_REQUEST         no
UnsupportedProtocol, InvalidURL    INVALID_REQUEST         no
RemoteProtocolError, ReadError,    PROTOCOL                yes
CloseError, DecodingError
WriteError                         CONNECT                 yes
TooManyRedirects                   TOO_MANY_REDIRECTS      yes
other TransportError               CONNECT                 yes
ssl.SSLError                       TLS                     no
=================================  ======================  ===============
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass

import httpx

from chaos_kitten.models.http import ErrorKind

_MAX_MESSAGE = 500
_TLS_MARKERS = ("[ssl", "ssl:", "sslerror", "certificate", "tlsv", "handshake")


@dataclass(frozen=True)
class ClassifiedError:
    kind: ErrorKind
    message: str
    maybe_delivered: bool


def _chain(exc: BaseException) -> list[BaseException]:
    seen: list[BaseException] = []
    cur: BaseException | None = exc
    while cur is not None and cur not in seen and len(seen) < 10:
        seen.append(cur)
        cur = cur.__cause__ or cur.__context__
    return seen


def _is_tls(exc: BaseException) -> bool:
    for e in _chain(exc):
        if isinstance(e, ssl.SSLError):
            return True
    text = str(exc).lower()
    return any(marker in text for marker in _TLS_MARKERS)


def _message(exc: BaseException, prefix: str) -> str:
    detail = str(exc).strip() or type(exc).__name__
    msg = f"{prefix}: {detail}"
    return msg if len(msg) <= _MAX_MESSAGE else msg[: _MAX_MESSAGE - 1] + "…"


def timeout_error(seconds: float) -> ClassifiedError:
    """The per-request total deadline expired (slow-drip responses)."""
    return ClassifiedError(
        ErrorKind.TIMEOUT, f"total deadline of {seconds:g}s exceeded", True
    )


def classify_exception(exc: BaseException) -> ClassifiedError | None:
    """Classify a transport exception, or ``None`` if it is not one."""
    if isinstance(exc, (httpx.ConnectTimeout, httpx.PoolTimeout)):
        return ClassifiedError(
            ErrorKind.TIMEOUT, _message(exc, "connect timeout"), False
        )
    if isinstance(exc, httpx.ReadTimeout):
        return ClassifiedError(ErrorKind.TIMEOUT, _message(exc, "read timeout"), True)
    if isinstance(exc, httpx.WriteTimeout):
        return ClassifiedError(ErrorKind.TIMEOUT, _message(exc, "write timeout"), True)
    if isinstance(exc, httpx.TimeoutException):
        return ClassifiedError(ErrorKind.TIMEOUT, _message(exc, "timeout"), True)
    if isinstance(exc, httpx.ProxyError):
        return ClassifiedError(ErrorKind.PROXY, _message(exc, "proxy error"), False)
    if isinstance(exc, httpx.ConnectError):
        if _is_tls(exc):
            return ClassifiedError(ErrorKind.TLS, _message(exc, "TLS error"), False)
        return ClassifiedError(
            ErrorKind.CONNECT, _message(exc, "connection failed"), False
        )
    if isinstance(exc, httpx.LocalProtocolError):
        return ClassifiedError(
            ErrorKind.INVALID_REQUEST, _message(exc, "invalid request"), False
        )
    if isinstance(exc, (httpx.RemoteProtocolError, httpx.ProtocolError)):
        return ClassifiedError(
            ErrorKind.PROTOCOL, _message(exc, "protocol error"), True
        )
    if isinstance(exc, (httpx.ReadError, httpx.CloseError)):
        return ClassifiedError(
            ErrorKind.PROTOCOL, _message(exc, "connection broken"), True
        )
    if isinstance(exc, httpx.WriteError):
        return ClassifiedError(ErrorKind.CONNECT, _message(exc, "write failed"), True)
    if isinstance(exc, httpx.DecodingError):
        return ClassifiedError(
            ErrorKind.PROTOCOL, _message(exc, "undecodable response"), True
        )
    if isinstance(exc, httpx.TooManyRedirects):
        return ClassifiedError(
            ErrorKind.TOO_MANY_REDIRECTS, _message(exc, "too many redirects"), True
        )
    if isinstance(exc, (httpx.UnsupportedProtocol, httpx.InvalidURL)):
        return ClassifiedError(
            ErrorKind.INVALID_REQUEST, _message(exc, "invalid URL"), False
        )
    if isinstance(exc, httpx.TransportError):
        return ClassifiedError(
            ErrorKind.CONNECT, _message(exc, "transport error"), True
        )
    if isinstance(exc, ssl.SSLError):
        return ClassifiedError(ErrorKind.TLS, _message(exc, "TLS error"), False)
    return None


__all__ = ["ClassifiedError", "classify_exception", "timeout_error"]
