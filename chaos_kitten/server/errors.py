"""The API error envelope and the exception handlers that produce it.

Every error response of the API has the same shape::

    {"error": {"code": "not_found", "message": "No scan with id 'x'.", "details": ...}}

``details`` is optional. Validation errors carry a list of
``{"loc": [...], "msg": str, "type": str}`` items (pydantic style, without the
offending input values, which may be secrets). Errors derived from
:class:`~chaos_kitten.exceptions.ChaosKittenError` with a hint carry
``{"hint": str}``.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable, Mapping, Sequence
from re import Pattern
from typing import Any, Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from chaos_kitten.engine.store import ScanNotFoundError, StoreError
from chaos_kitten.exceptions import (
    ChaosKittenError,
    ConfigError,
    DependencyError,
    ReportError,
    SpecError,
)

logger = logging.getLogger(__name__)

#: Error code per HTTP status, for errors raised without an explicit code.
STATUS_CODES: Final[Mapping[int, str]] = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    422: "validation_error",
    429: "too_many_requests",
    503: "unavailable",
}

#: Headers sent with every 401 response.
UNAUTHORIZED_HEADERS: Final[Mapping[str, str]] = {
    "WWW-Authenticate": 'Bearer realm="chaos-kitten"'
}


def code_for_status(status: int) -> str:
    """The envelope ``code`` used for ``status`` when none is given."""
    if status >= 500 and status not in STATUS_CODES:
        return "internal"
    return STATUS_CODES.get(status, "bad_request")


class ApiError(Exception):
    """An error that becomes an error-envelope response.

    Args:
        status: HTTP status code.
        message: human-readable explanation (safe to show to the user).
        code: envelope code; derived from ``status`` when omitted.
        details: optional JSON-serialisable details.
        headers: extra response headers.
    """

    def __init__(
        self,
        status: int,
        message: str,
        *,
        code: str | None = None,
        details: Any = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code or code_for_status(status)
        self.details = details
        self.headers = dict(headers or {})


def not_found(message: str) -> ApiError:
    return ApiError(404, message, code="not_found")


def conflict(message: str) -> ApiError:
    return ApiError(409, message, code="conflict")


def validation_error(
    message: str, *, loc: Sequence[str | int] | None = None, details: Any = None
) -> ApiError:
    """A 422 ``validation_error``; ``loc`` builds a one-item pydantic-style detail list."""
    if details is None and loc is not None:
        details = [{"loc": list(loc), "msg": message, "type": "value_error"}]
    return ApiError(422, message, code="validation_error", details=details)


def envelope(code: str, message: str, details: Any = None) -> dict[str, Any]:
    """The JSON body of an error response."""
    error: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    return {"error": error}


def error_response(
    status: int,
    message: str,
    *,
    code: str | None = None,
    details: Any = None,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """A JSON error-envelope response."""
    merged = dict(headers or {})
    if status == 401:
        merged = {**UNAUTHORIZED_HEADERS, **merged}
    merged.setdefault("Cache-Control", "no-store")
    return JSONResponse(
        envelope(code or code_for_status(status), message, details),
        status_code=status,
        headers=merged,
    )


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def clean_validation_errors(
    errors: Iterable[Mapping[str, Any]], *, prefix: Sequence[str | int] = ()
) -> list[dict[str, Any]]:
    """pydantic/FastAPI error dicts reduced to ``loc``/``msg``/``type``.

    The ``input`` and ``ctx`` members are dropped: inputs may contain secrets
    (passwords, tokens) and ``ctx`` may hold non-serialisable exceptions.
    """
    out: list[dict[str, Any]] = []
    for err in errors:
        loc = [*prefix, *(_json_safe(part) for part in err.get("loc", ()))]
        out.append(
            {
                "loc": loc,
                "msg": str(err.get("msg", "invalid value")),
                "type": str(err.get("type", "value_error")),
            }
        )
    return out


def chaos_error_status(exc: ChaosKittenError) -> int:
    """HTTP status for a :class:`ChaosKittenError` reaching the API boundary."""
    if isinstance(exc, ScanNotFoundError):
        return 404
    if isinstance(exc, (ConfigError, SpecError, ReportError)):
        return 422
    if isinstance(exc, DependencyError):
        return 400
    if isinstance(exc, StoreError):
        return 500
    return 400


def from_chaos_error(exc: ChaosKittenError, *, status: int | None = None) -> ApiError:
    """Translate a domain error into an :class:`ApiError` (message + hint)."""
    code_status = status or chaos_error_status(exc)
    details: Any = None
    if isinstance(exc, ConfigError) and isinstance(exc.__cause__, ValidationError):
        details = clean_validation_errors(exc.__cause__.errors())
    if exc.hint:
        details = {"hint": exc.hint} if details is None else details
    message = exc.message or type(exc).__name__
    if code_status >= 500:
        logger.error("server error: %s", message)
    return ApiError(code_status, message, details=details)


# --------------------------------------------------------------------- handlers


async def _api_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ApiError)
    return error_response(
        exc.status, exc.message, code=exc.code, details=exc.details, headers=exc.headers
    )


async def _validation_handler(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    details = clean_validation_errors(exc.errors())
    first = details[0] if details else None
    if first is not None:
        where = ".".join(str(p) for p in first["loc"] if p != "body")
        message = f"{where}: {first['msg']}" if where else str(first["msg"])
    else:
        message = "The request is invalid."
    return error_response(422, message, code="validation_error", details=details)


async def _http_error_handler(request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    status = exc.status_code
    path = request.url.path
    if status == 405 and _is_api_path(path) and not _matches_api_route(request):
        status = 404  # an unknown API path, whatever the method
    if status == 404:
        message = f"Nothing here: {request.method} {path}"
    elif status == 405:
        message = f"{request.method} is not allowed on {path}"
    else:
        message = str(exc.detail) if exc.detail else "Request failed."
    headers = dict(exc.headers or {})
    return error_response(status, message, headers=headers)


async def _chaos_error_handler(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ChaosKittenError)
    api = from_chaos_error(exc)
    return error_response(api.status, api.message, code=api.code, details=api.details)


def _is_api_path(path: str) -> bool:
    return path == "/api" or path.startswith("/api/")


def _matches_api_route(request: Request) -> bool:
    """Whether any API route (not the SPA catch-all) matches the request path.

    The route patterns are published by ``create_app`` as
    ``app.state.api_route_patterns``.
    """
    app = request.scope.get("app")
    state = getattr(app, "state", None)
    patterns: Iterable[Pattern[str]] = getattr(state, "api_route_patterns", ())
    path = request.url.path
    return any(pattern.match(path) for pattern in patterns)


def install_error_handlers(app: FastAPI) -> None:
    """Register the envelope handlers on ``app``."""
    app.add_exception_handler(ApiError, _api_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_handler)
    app.add_exception_handler(StarletteHTTPException, _http_error_handler)
    app.add_exception_handler(ChaosKittenError, _chaos_error_handler)


__all__ = [
    "STATUS_CODES",
    "UNAUTHORIZED_HEADERS",
    "ApiError",
    "chaos_error_status",
    "clean_validation_errors",
    "code_for_status",
    "conflict",
    "envelope",
    "error_response",
    "from_chaos_error",
    "install_error_handlers",
    "not_found",
    "validation_error",
]
