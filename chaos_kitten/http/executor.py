"""HttpExecutor: the single choke point for every request Chaos Kitten makes.

For each :class:`~chaos_kitten.models.http.RequestSpec` the executor

1. builds the URL and body (:mod:`.urls`, :mod:`.bodies`) — payload bytes are
   preserved and the exact request-target is put on the wire;
2. checks scope (:class:`.ScopePolicy`), safety (:class:`.SafetyPolicy`) and
   the time budget, then lets an optional interceptor modify or veto the
   request (a modified request is checked again); login and token requests
   get the same scope and safety checks;
3. takes a global and a per-host concurrency slot, waits for any host pause
   and a rate-limit token, and charges the request budget;
4. attaches the identity's credentials (``identity=None`` strips them all;
   credential-bearing ``target.headers`` are dropped then, and
   ``Authorization``/``Cookie`` from ``target.headers`` are only sent for the
   ``default`` identity), re-checks method overrides on the request as
   built, sends with a total deadline and reads at most
   ``max_response_bytes`` *decoded* bytes (bounded decompression; a body cut
   off mid-way is kept with ``ErrorKind.PROTOCOL`` and never retried);
5. follows redirects manually when asked (scope + exclude check per hop,
   credentials stripped on cross-origin hops), retries per
   :class:`.RetryPolicy` (a short 429/503 pause holds the host; an endpoint
   that stays throttled is held back on its own, see
   :meth:`HttpExecutor._apply_throttle`), re-authenticates once on 401 for
   login/OAuth2 identities;
6. returns an :class:`~chaos_kitten.models.http.Exchange` with redacted
   request *and* response records (the scan's own secrets and credential
   query parameters are masked wherever the target reflects them: body,
   headers, ``Location``, ``final_url``, redirect chain), an
   :class:`~chaos_kitten.models.http.ErrorKind` and timings, updates
   :attr:`HttpExecutor.stats` and writes an audit entry.

``send`` never raises for network, scope, safety or budget problems — they
are reported through ``Exchange.error_kind``. Programming errors (and
exceptions from non-httpx transports) propagate.

Conventions understood in ``RequestSpec.tags``:

* ``path_params_encoding: raw`` — substitute path parameters without encoding
  ``/`` (path traversal *in the path*; the request-target is sent verbatim).
"""

from __future__ import annotations

import asyncio
import http.cookiejar
import importlib.util
import json
import logging
import random
import ssl
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from time import perf_counter
from types import TracebackType
from typing import Any
from urllib.parse import urlencode

import httpx

from chaos_kitten import __version__
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import AuthError, ConfigError, ScopeError, SpecError
from chaos_kitten.http.audit import AuditEntry, AuditSink
from chaos_kitten.http.auth import (
    NO_CREDENTIALS,
    AuthManager,
    AuthRequest,
    AuthResponse,
    Credentials,
)
from chaos_kitten.http.bodies import (
    EMPTY_BODY,
    BodyEncodingError,
    EncodedBody,
    encode_body,
)
from chaos_kitten.http.errors import ClassifiedError, classify_exception, timeout_error
from chaos_kitten.http.ratelimit import Clock, HostLimiter, RateLimiter, Sleep
from chaos_kitten.http.redaction import (
    REDACTED,
    USER_CREDENTIAL_HEADERS,
    Redactor,
    is_sensitive_header,
)
from chaos_kitten.http.retry import RetryDecision, RetryPolicy
from chaos_kitten.http.safety import SafetyDecision, SafetyPolicy
from chaos_kitten.http.scope import (
    ScopePolicy,
    is_metadata_host,
    origin_of,
    same_origin,
)
from chaos_kitten.http.stats import ExecutorStats, StatsRecorder
from chaos_kitten.http.urls import (
    BuiltUrl,
    UrlBuildError,
    build_url,
    encode_component,
    from_httpx_url,
    resolve_location,
)
from chaos_kitten.http.wire import (
    InvalidRequestError,
    cookie_pair,
    decode_text,
    encode_header,
    parse_cookie_header,
    read_body,
    validate_cookie,
    validate_method,
)
from chaos_kitten.models.http import (
    ErrorKind,
    Exchange,
    FormBody,
    JsonBody,
    RequestRecord,
    RequestSpec,
    ResponseRecord,
)
from chaos_kitten.url_credentials import (
    basic_authorization,
    basic_token,
    mask_url_credentials,
    strip_url_credentials,
)

logger = logging.getLogger(__name__)

#: Interactive hook: return a (possibly modified) spec, or ``None`` to skip it.
Interceptor = Callable[[RequestSpec], Awaitable[RequestSpec | None]]

RAW_PATH_PARAMS_TAG = "path_params_encoding"
#: Largest burst :meth:`HttpExecutor.send_burst` sends at once.
MAX_BURST = 50
#: Request bodies are recorded up to this size.
RECORD_BODY_CAP = 64 * 1024
FETCH_MAX_BYTES = 16 * 1024 * 1024
AUTH_MAX_BYTES = 1024 * 1024
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
#: Host-wide pauses one endpoint may cause before its throttling is treated as
#: endpoint-local (reset whenever the endpoint answers normally again).
MAX_HOST_PAUSES_PER_ENDPOINT = 2

_TRANSPORT_KINDS = frozenset(
    {
        ErrorKind.TIMEOUT,
        ErrorKind.CONNECT,
        ErrorKind.TLS,
        ErrorKind.PROTOCOL,
        ErrorKind.PROXY,
    }
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _decode_header(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _raw_header(response: httpx.Response, name: str) -> str | None:
    """First value of header ``name`` as received (before any redaction)."""
    lname = name.lower().encode("ascii")
    for key, value in response.headers.raw:
        if key.lower() == lname:
            return _decode_header(value)
    return None


class _RejectAllCookies(http.cookiejar.DefaultCookiePolicy):
    """The shared client jar never stores cookies (no bleed between requests)."""

    def set_ok(self, cookie: http.cookiejar.Cookie, request: Any) -> bool:
        return False

    def return_ok(self, cookie: http.cookiejar.Cookie, request: Any) -> bool:
        return False


class _BorrowedTransport(httpx.AsyncBaseTransport):
    """Wraps a caller-owned transport so closing the client does not close it."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        return None


@dataclass(frozen=True)
class _Options:
    intercept: bool = True
    honour_dry_run: bool = True
    max_bytes: int | None = None
    follow_redirects: bool | None = None
    #: ``Authorization: Basic`` from URL credentials for this request's origin
    #: (:meth:`HttpExecutor.fetch_text`); an explicit one still wins.
    basic: str | None = None


_DEFAULTS = _Options()


@dataclass(frozen=True)
class _Prepared:
    spec: RequestSpec
    method: str
    url: BuiltUrl
    body: EncodedBody
    max_bytes: int
    follow: bool
    timeout: httpx.Timeout
    deadline: float
    basic: str | None = None


@dataclass
class _Raw:
    response: httpx.Response
    body: bytes
    truncated: bool
    size: int
    ttfb_ms: float
    #: The body read failed after the status line and headers arrived.
    error: ClassifiedError | None = None


@dataclass
class _Throttle:
    """What the server told us about one endpoint (429/503 memory)."""

    until: float = 0.0  # refuse to send before this (monotonic)
    host_pauses: int = 0  # consecutive host-wide pauses caused without relief


@dataclass
class _Outcome:
    """Result of one attempt (initial request plus redirect hops)."""

    record: RequestRecord | None = None
    response: ResponseRecord | None = None
    error_kind: ErrorKind = ErrorKind.NONE
    error: str | None = None
    maybe_delivered: bool = False
    wire_requests: int = 0
    started_at: datetime | None = None
    budget_refused: bool = False
    #: The first request was refused as materialized (credentials added):
    #: nothing was sent (see :meth:`SafetyPolicy.check_wire`).
    refused: SafetyDecision | None = None

    def fail(self, err: ClassifiedError) -> _Outcome:
        self.response = None
        self.error_kind = err.kind
        self.error = err.message
        self.maybe_delivered = err.maybe_delivered
        return self


class HttpExecutor:
    """Scoped, rate-limited, audited HTTP client for one scan.

    Use as an async context manager::

        async with HttpExecutor(config) as http:
            exchange = await http.send(RequestSpec(method="GET", path="/users/{id}",
                                                   path_params={"id": "1"}))

    Entering creates the HTTP client and logs in every login/OAuth2 identity
    (raising :class:`~chaos_kitten.exceptions.AuthError` on failure — scans
    fail closed). The executor may be entered again after it was exited, and
    nested ``async with`` blocks share one session. ``transport``, ``clock``,
    ``sleep`` and ``rng`` are injectable for tests.
    """

    def __init__(
        self,
        config: ChaosKittenConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        audit: AuditSink | None = None,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
        rng: random.Random | None = None,
        scan_id: str | None = None,
    ) -> None:
        self.config = config
        self.scope = ScopePolicy.from_config(config)
        self.safety = SafetyPolicy.from_config(config, clock=clock)
        self.redactor = Redactor.from_config(config)
        self._auth = AuthManager.from_config(
            config.auth, clock=clock, on_secret=self.redactor.add_secret
        )
        for secret in self._auth.secrets():
            self.redactor.add_secret(secret)
        self._retry = RetryPolicy.from_config(config.executor.retry)
        self._audit = audit
        self._transport = transport
        self._clock = clock
        self._sleep = sleep
        self._rng = rng or random.Random()
        self._scan_id = scan_id
        self._base_url = config.target.base_url
        #: ``Authorization: Basic`` per origin, for credentials that were in a
        #: URL's userinfo (``https://user:password@host``, see
        #: ``TargetConfig.url_credentials``). Sent like a configured
        #: ``Authorization`` header (default identity only, never with
        #: ``identity=None`` or across origins) and only to that origin; an
        #: explicit ``Authorization`` (target header, identity) wins.
        self._url_basic: dict[str, str] = {}
        #: The same per URL, for :meth:`fetch_text` (a spec URL's own
        #: credentials win over the target's on a shared origin).
        self._url_basic_exact: dict[str, str] = {}
        for url, username, password in config.target.url_credentials:
            value = f"Basic {basic_token(username, password)}"
            self._url_basic_exact.setdefault(url, value)
            try:
                origin = origin_of(httpx.URL(url))
            except (httpx.InvalidURL, ValueError):  # pragma: no cover - validated
                continue
            self._url_basic.setdefault(origin, value)
        self._base_path = (
            httpx.URL(self._base_url)
            .raw_path.decode("ascii")
            .split("?", 1)[0]
            .rstrip("/")
        )
        self._user_agent = config.executor.user_agent or f"ChaosKitten/{__version__}"
        self._client: httpx.AsyncClient | None = None
        self._limiter: RateLimiter | None = None
        self._depth = 0
        self._interceptor: Interceptor | None = None
        self._stats = StatsRecorder()
        self._seq = 0
        self._audit_warned = False
        self._throttles: dict[str, _Throttle] = {}

    # ------------------------------------------------------------- public API

    @property
    def identities(self) -> list[str]:
        """Configured identities with credentials (``default`` first)."""
        return self._auth.names

    @property
    def stats(self) -> ExecutorStats:
        """A snapshot of the counters."""
        return self._stats.snapshot()

    @property
    def is_open(self) -> bool:
        return self._client is not None

    async def current_token(self, identity: str) -> str | None:
        """The live header token of ``identity`` (``None`` if it has none).

        Includes tokens obtained at runtime by ``login`` and
        ``oauth2_client_credentials`` identities (an expired OAuth2 token is
        refreshed first). Matches
        :data:`chaos_kitten.detection.base.CredentialLookup`, so the engine
        passes it as ``CheckContext.credential_lookup``. Never raises: a failed
        refresh is logged and answered with ``None``; a closed executor answers
        with the last known token and refreshes nothing.
        """
        if self._client is None:
            ident = self._auth.get(identity)
            return ident.current_token() if ident is not None else None
        try:
            return await self._auth.current_token(identity, self._auth_send)
        except AuthError as exc:
            logger.warning("cannot read the token of identity %r: %s", identity, exc)
            return None

    def set_interceptor(self, fn: Interceptor | None) -> None:
        """Install (or remove) a hook that may modify or veto each request."""
        self._interceptor = fn

    async def __aenter__(self) -> HttpExecutor:
        if self._depth > 0:
            self._depth += 1
            return self
        self._auth.check_dependencies()
        self._limiter = RateLimiter.from_config(
            self.config.executor, clock=self._clock, sleep=self._sleep
        )
        kwargs = self._client_kwargs()
        try:
            self._client = httpx.AsyncClient(**kwargs)
        except (ValueError, TypeError, httpx.InvalidURL) as exc:
            raise ConfigError(
                f"invalid executor settings: {exc}", hint="Check executor.proxy."
            ) from exc
        self._depth = 1
        self.safety.start()
        try:
            if self.safety.dry_run:
                logger.info(
                    "dry run: identities are not logged in and no request is sent"
                )
            else:
                await self._auth.bootstrap(self._auth_send)
        except BaseException:
            await self.aclose()
            raise
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._depth == 0:
            return
        self._depth -= 1
        if self._depth == 0:
            await self._close()

    async def aclose(self) -> None:
        """Close the session regardless of nesting depth (idempotent)."""
        self._depth = 0
        await self._close()

    async def send(self, spec: RequestSpec) -> Exchange:
        """Send one request. Never raises for network/scope/safety/budget problems."""
        return await self._send(spec, _DEFAULTS)

    async def send_many(self, specs: Sequence[RequestSpec]) -> list[Exchange]:
        """Send requests concurrently (bounded by the limits); results keep input order."""
        self._require_client()
        tasks = [asyncio.ensure_future(self.send(s)) for s in specs]
        try:
            return list(await asyncio.gather(*tasks))
        except BaseException:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    async def send_burst(self, specs: Sequence[RequestSpec]) -> list[Exchange]:
        """Send up to :data:`MAX_BURST` requests released together (race tests).

        Every request is scope/safety checked first; the whole burst is charged
        to the budget at once (all or nothing) and to the rate limiter as one
        debt, then all requests wait behind a barrier and start simultaneously.
        Bursts never retry and never follow redirects.
        """
        self._require_client()
        t0 = perf_counter()
        items = list(specs)
        results: list[Exchange | None] = [None] * len(items)
        ready: list[tuple[int, _Prepared]] = []
        for i, spec in enumerate(items):
            if i >= MAX_BURST:
                results[i] = self._refused(
                    spec, ErrorKind.INVALID_REQUEST, f"burst larger than {MAX_BURST}"
                )
                continue
            prepared = await self._prepare(spec, _DEFAULTS)
            if isinstance(prepared, Exchange):
                results[i] = prepared
            else:
                ready.append((i, prepared))
        if ready:
            if self.safety.dry_run:
                for i, p in ready:
                    results[i] = await self._dry_run(p)
            elif not self.safety.try_reserve(len(ready)):
                reason = self.safety.budget_decision().reason
                for i, p in ready:
                    results[i] = self._refused(
                        p.spec, ErrorKind.BUDGET_EXHAUSTED, reason, p.url, p.method
                    )
            else:
                for i, exchange in await self._fire_burst(ready):
                    results[i] = exchange
        out: list[Exchange] = []
        for maybe in results:
            assert maybe is not None
            out.append(await self._finish(maybe, t0))
        return out

    async def fetch_text(self, url: str) -> str:
        """Scoped GET of a remote document (spec, ``$ref``); follows in-scope redirects.

        Raises :class:`ScopeError` if the URL (or a redirect) leaves the scope
        and :class:`SpecError` for any other failure. Credentials are only
        sent when the URL is on the target's origin. Credentials in the URL's
        userinfo (``https://user:password@host/openapi.json``) are sent as
        ``Authorization: Basic`` to that URL's origin (never across origins on
        a redirect) unless an explicit ``Authorization`` is configured for it
        (``target.headers``, the identity), as for scan requests, and masked
        in every message. Works in dry-run mode.
        """
        self._require_client()
        shown = mask_url_credentials(url)
        try:
            built = build_url(self._base_url, url)
        except UrlBuildError as exc:
            raise SpecError(
                mask_url_credentials(f"invalid URL {url!r}: {exc}")
            ) from exc
        decision = self.scope.check(built.url)
        if not decision.allowed:
            raise ScopeError(
                f"{decision.url} is outside the scan scope: {decision.reason}",
                hint="Add the host to safety.allowed_domains if you trust it.",
            )
        identity = (
            "default" if same_origin(built.origin_url, self.scope.target_url) else None
        )
        headers = {
            "Accept": "application/json, application/yaml;q=0.9, text/plain;q=0.8, */*;q=0.5"
        }
        # Credentials for this URL: its own userinfo, else those configured
        # for its origin (a spec on another allowed host is fetched without
        # the target's identity, but with the credentials of its own URL).
        basic = (
            basic_authorization(url)
            or self._url_basic_exact.get(url)
            or self._url_basic.get(built.origin)
        )
        if basic is not None:
            self.redactor.add_secret(basic.split(" ", 1)[1])
        spec = RequestSpec(
            method="GET",
            path=strip_url_credentials(url),
            identity=identity,
            headers=headers,
        )
        options = _Options(
            intercept=False,
            honour_dry_run=False,
            max_bytes=FETCH_MAX_BYTES,
            follow_redirects=True,
            basic=basic,
        )
        exchange = await self._send(spec, options)
        if exchange.error_kind == ErrorKind.SCOPE_BLOCKED:
            raise ScopeError(
                mask_url_credentials(f"fetching {shown} was blocked: {exchange.error}")
            )
        response = exchange.response
        if response is None or exchange.error_kind != ErrorKind.NONE:
            raise SpecError(
                mask_url_credentials(
                    f"could not fetch {shown}: "
                    f"{exchange.error or exchange.error_kind.value}"
                )
            )
        if not response.ok:
            raise SpecError(f"could not fetch {shown}: HTTP {response.status}")
        if response.body_truncated:
            raise SpecError(f"{shown} is larger than {FETCH_MAX_BYTES} bytes")
        return response.body

    # ------------------------------------------------------------ lifecycle

    def _client_kwargs(self) -> dict[str, Any]:
        """Keyword arguments for :class:`httpx.AsyncClient` (exposed for tests)."""
        ex = self.config.executor
        kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(
                connect=ex.timeout.connect,
                read=ex.timeout.read,
                write=ex.timeout.read,
                pool=ex.timeout.total,
            ),
            "limits": httpx.Limits(
                max_connections=max(ex.max_concurrency, MAX_BURST),
                max_keepalive_connections=ex.max_concurrency,
            ),
            "follow_redirects": False,
            "trust_env": False,  # no implicit proxies or .netrc credentials
            "http2": ex.http2,
            "cookies": http.cookiejar.CookieJar(policy=_RejectAllCookies()),
            "verify": self._verify(),
        }
        if self._transport is not None:
            kwargs["transport"] = _BorrowedTransport(self._transport)
        elif ex.proxy:
            kwargs["proxy"] = ex.proxy
        if ex.http2 and importlib.util.find_spec("h2") is None:
            raise ConfigError(
                "executor.http2 requires the 'h2' package",
                hint="pip install 'httpx[http2]'",
            )
        return kwargs

    def _verify(self) -> ssl.SSLContext | bool:
        ex = self.config.executor
        if not ex.verify_tls:
            logger.warning("TLS certificate verification is disabled")
            return False
        if ex.ca_bundle:
            try:
                return ssl.create_default_context(cafile=ex.ca_bundle)
            except (OSError, ssl.SSLError) as exc:
                raise ConfigError(
                    f"cannot load CA bundle {ex.ca_bundle!r}: {exc}"
                ) from exc
        return True

    async def _close(self) -> None:
        client, self._client = self._client, None
        self._limiter = None
        try:
            if client is not None:
                await client.aclose()
        finally:
            if self._audit is not None:
                try:
                    await self._audit.aclose()
                except OSError as exc:  # pragma: no cover - disk errors
                    logger.warning("closing the audit log failed: %s", exc)

    def _require_client(self) -> httpx.AsyncClient:
        if self._client is None:
            raise RuntimeError(
                "HttpExecutor is not open; use 'async with HttpExecutor(config) as http:'"
            )
        return self._client

    def _require_limiter(self) -> RateLimiter:
        if self._limiter is None:
            raise RuntimeError("HttpExecutor is not open")
        return self._limiter

    # ---------------------------------------------------------- preparation

    async def _send(self, spec: RequestSpec, options: _Options) -> Exchange:
        self._require_client()
        t0 = perf_counter()
        prepared = await self._prepare(spec, options)
        if isinstance(prepared, Exchange):
            exchange = prepared
        elif options.honour_dry_run and self.safety.dry_run:
            exchange = await self._dry_run(prepared)
        else:
            async with self._require_limiter().slot(prepared.url.origin) as host:
                exchange = await self._execute(prepared, host)
        return await self._finish(exchange, t0)

    async def _prepare(
        self, spec: RequestSpec, options: _Options
    ) -> _Prepared | Exchange:
        """Build and check ``spec``; give the interceptor one chance to change it."""
        current = spec
        intercepted = False
        while True:
            result = self._check(current, options)
            if isinstance(result, Exchange):
                return result
            if not options.intercept or self._interceptor is None or intercepted:
                return result
            intercepted = True
            replacement = await self._interceptor(current)
            if replacement is None:
                return self._refused(
                    current,
                    ErrorKind.SAFETY_BLOCKED,
                    "skipped by user",
                    result.url,
                    result.method,
                )
            if replacement == current:
                return result
            current = replacement  # re-checked on the next iteration

    def _check(self, spec: RequestSpec, options: _Options) -> _Prepared | Exchange:
        try:
            method = validate_method(spec.method)
            raw = spec.tags.get(RAW_PATH_PARAMS_TAG, "").strip().lower() == "raw"
            url = build_url(
                self._base_url, spec.path, spec.path_params, spec.query, raw_params=raw
            )
            body = encode_body(spec.body, method)
            if body.query:
                url = url.with_query(body.query)
            for name, value in spec.headers.items():
                encode_header(name, value)
            for name, value in spec.cookies.items():
                validate_cookie(name, value)
            if (
                spec.identity is not None
                and spec.identity != "default"
                and not self._auth.knows(spec.identity)
            ):
                raise InvalidRequestError(f"unknown identity {spec.identity!r}")
        except (UrlBuildError, BodyEncodingError, InvalidRequestError) as exc:
            return self._refused(spec, ErrorKind.INVALID_REQUEST, str(exc))
        scope = self.scope.check(url.url)
        if not scope.allowed:
            return self._refused(
                spec,
                ErrorKind.SCOPE_BLOCKED,
                f"out of scope: {scope.reason}",
                url,
                method,
            )
        safety = self.safety.check(
            spec,
            method=method,
            paths=self._path_spellings(url),
            query=url.query,
            origin=url.origin,
        )
        if not safety.allowed:
            return self._refused(
                spec,
                safety.kind or ErrorKind.SAFETY_BLOCKED,
                safety.reason,
                url,
                method,
            )
        timing = self.safety.check_time()
        if not timing.allowed:
            return self._refused(
                spec, ErrorKind.BUDGET_EXHAUSTED, timing.reason, url, method
            )
        ex = self.config.executor
        read = spec.timeout if spec.timeout else ex.timeout.read
        deadline = (
            spec.timeout + ex.timeout.connect if spec.timeout else ex.timeout.total
        )
        follow = options.follow_redirects
        if follow is None:
            follow = (
                spec.follow_redirects
                if spec.follow_redirects is not None
                else ex.follow_redirects
            )
        return _Prepared(
            spec=spec,
            method=method,
            url=url,
            body=body,
            max_bytes=options.max_bytes or ex.max_response_bytes,
            follow=follow,
            timeout=httpx.Timeout(
                connect=ex.timeout.connect, read=read, write=read, pool=deadline
            ),
            deadline=deadline,
            basic=options.basic,
        )

    def _path_spellings(self, url: BuiltUrl) -> list[str]:
        paths = [url.path]
        if self._base_path and url.path.startswith(self._base_path + "/"):
            paths.append(url.path[len(self._base_path) :])
        return paths

    # ------------------------------------------------------------ execution

    async def _execute(self, p: _Prepared, host: HostLimiter) -> Exchange:
        wait = self._throttled_for(p)
        if wait > 0:
            return self._refused(
                p.spec,
                ErrorKind.RATE_LIMITED,
                f"not sent: the server throttles this endpoint (retry in {wait:.0f}s)",
                p.url,
                p.method,
            )
        attempt = 0
        tries = 0
        reauthed = False
        last: _Outcome | None = None
        while True:
            try:
                creds = await self._auth.credentials(p.spec.identity, self._auth_send)
            except AuthError as exc:
                self._stats.raw.auth_failures += 1
                if last is not None:
                    return self._to_exchange(p, last, tries)
                return self._refused(
                    p.spec, ErrorKind.INVALID_REQUEST, f"auth: {exc}", p.url, p.method
                )
            outcome = await self._attempt(p, creds, host)
            if outcome.refused is not None:
                refused = outcome.refused
                kind = refused.kind or ErrorKind.SAFETY_BLOCKED
                if last is None:
                    return self._refused(p.spec, kind, refused.reason, p.url, p.method)
                # A retry (fresh credentials after a 401) was refused: keep
                # the answer we have and say why it was not sent again.
                last.error_kind, last.error = kind, f"not resent: {refused.reason}"
                return self._to_exchange(p, last, tries)
            if outcome.budget_refused:
                if last is None:
                    reason = self.safety.budget_decision().reason
                    return self._refused(
                        p.spec, ErrorKind.BUDGET_EXHAUSTED, reason, p.url, p.method
                    )
                if last.response is not None and last.response.status == 429:
                    last.error_kind, last.error = (
                        ErrorKind.RATE_LIMITED,
                        "rate limited; request budget exhausted",
                    )
                return self._to_exchange(p, last, tries)
            tries += 1
            last = outcome
            response = outcome.response
            if outcome.error_kind == ErrorKind.NONE and response is not None:
                if (
                    response.status == 401
                    and not reauthed
                    and self._can_reauth(p.spec, creds)
                ):
                    reauthed = True
                    assert creds.identity is not None
                    try:
                        if await self._auth.reauthenticate(
                            creds.identity, creds.generation, self._auth_send
                        ):
                            continue  # resend once with fresh credentials
                    except AuthError as exc:
                        self._stats.raw.auth_failures += 1
                        logger.warning(
                            "re-authentication of %r failed: %s", creds.identity, exc
                        )
                        outcome.error = f"re-authentication failed: {exc}"
                    return self._to_exchange(p, outcome, tries)
                decision = self._retry.on_status(
                    method=p.method,
                    status=response.status,
                    retry_after=response.header("retry-after"),
                    attempt=attempt,
                    allowed=p.spec.retry,
                    rng=self._rng,
                )
                decision = self._apply_throttle(p, host, decision, response.status)
                if decision.retry:
                    attempt += 1
                    self._stats.raw.retries += 1
                    if decision.pause_host <= 0 and decision.delay > 0:
                        await self._sleep(decision.delay)
                    continue  # a host pause is honoured when the next token is taken
                if decision.give_up is not None:
                    outcome.error_kind, outcome.error = (
                        decision.give_up,
                        decision.reason,
                    )
                return self._to_exchange(p, outcome, tries)
            if outcome.error_kind in _TRANSPORT_KINDS and response is None:
                err_decision = self._retry.on_error(
                    method=p.method,
                    kind=outcome.error_kind,
                    maybe_delivered=outcome.maybe_delivered,
                    attempt=attempt,
                    allowed=p.spec.retry,
                    rng=self._rng,
                )
                if err_decision.retry:
                    attempt += 1
                    self._stats.raw.retries += 1
                    await self._sleep(err_decision.delay)
                    continue
            return self._to_exchange(p, outcome, tries)

    # ------------------------------------------------------------ throttling

    def _endpoint_key(self, p: _Prepared) -> str:
        endpoint = p.spec.tags.get("endpoint")
        if endpoint:
            return f"{p.url.origin} {endpoint}"
        return f"{p.url.origin} {p.method} {p.spec.path.split('?', 1)[0]}"

    def _throttled_for(self, p: _Prepared) -> float:
        """Seconds the server asked us to leave this endpoint alone (0 = none)."""
        state = self._throttles.get(self._endpoint_key(p))
        if state is None:
            return 0.0
        return max(0.0, state.until - self._clock())

    def _apply_throttle(
        self, p: _Prepared, host: HostLimiter, decision: RetryDecision, status: int
    ) -> RetryDecision:
        """Decide whether a 429/503 pauses the whole host or only this endpoint.

        A short, honoured ``Retry-After`` (or backoff) pauses the host — the
        polite reaction to a host-wide rate limit — but only while pausing
        helps: an endpoint that is still throttled after
        :data:`MAX_HOST_PAUSES_PER_ENDPOINT` host pauses (a login lockout, a
        disabled endpoint), an over-long ``Retry-After`` and give-ups only
        put *that endpoint* on hold, so one throttled endpoint cannot stall
        the scan of every other one.
        """
        key = self._endpoint_key(p)
        if decision.pause_host <= 0:
            state = self._throttles.get(key)
            if state is not None and status not in (429, 503):
                state.host_pauses = 0  # the server answers normally again
            return decision
        state = self._throttles.setdefault(key, _Throttle())
        if decision.retry and state.host_pauses < MAX_HOST_PAUSES_PER_ENDPOINT:
            state.host_pauses += 1
            host.pause(decision.pause_host)
            return decision
        state.until = max(state.until, self._clock() + decision.pause_host)
        if decision.retry:
            return RetryDecision(
                False,
                give_up=ErrorKind.RATE_LIMITED if status == 429 else None,
                reason=(
                    f"HTTP {status}: this endpoint stays throttled; requests to it "
                    f"are held for {decision.pause_host:g}s"
                ),
            )
        return replace(decision, pause_host=0.0)

    def _can_reauth(self, spec: RequestSpec, creds: Credentials) -> bool:
        """Only when the request used the identity's own, unmodified credentials."""
        if not creds.refreshable or creds.identity is None:
            return False
        overridden = {h.lower() for h in spec.headers}
        if overridden & {n.lower() for n, _ in creds.headers}:
            return False
        return not ("cookie" in overridden and creds.jar is not None)

    async def _attempt(
        self, p: _Prepared, creds: Credentials, host: HostLimiter
    ) -> _Outcome:
        """One attempt: the request plus any redirect hops. Never raises transport errors."""
        limiter = self._require_limiter()
        out = _Outcome()
        url, method, body = p.url, p.method, p.body
        chain: list[str] = []
        hop_host = host
        hops = 0
        while True:
            same = same_origin(url.origin_url, p.url.origin_url)
            request, record = self._materialize(
                p.spec,
                method,
                url,
                body,
                creds if same else NO_CREDENTIALS,
                strip=not same,
                timeout=p.timeout,
                basic=p.basic,
            )
            wire = self._check_wire(request)
            if not wire.allowed:
                if out.wire_requests == 0:
                    out.refused = wire
                else:
                    out.error_kind = wire.kind or ErrorKind.SAFETY_BLOCKED
                    out.error = f"redirect to {url.display} blocked: {wire.reason}"
                return out
            await hop_host.acquire_token()
            if not self.safety.try_reserve():
                if out.wire_requests == 0:
                    out.budget_refused = True
                else:
                    out.error = "redirect not followed: request budget exhausted"
                return out
            if out.record is None:
                out.record = record
                out.started_at = _utcnow()
            self._stats.raw.sent += 1
            out.wire_requests += 1
            try:
                raw = await self._transmit(request, p.deadline, p.max_bytes)
            except asyncio.TimeoutError:
                return out.fail(timeout_error(p.deadline))
            except Exception as exc:
                classified = classify_exception(exc)
                if classified is None:
                    raise
                return out.fail(classified)
            response = self._response_record(raw, url, chain)
            out.response, out.error_kind, out.error = response, ErrorKind.NONE, None
            if raw.error is not None:
                # The status line and headers arrived but the body broke off
                # (a crashing handler, bad compression): keep what we got —
                # a 500 traceback is evidence — and never re-send.
                out.error_kind = raw.error.kind
                out.error = f"response body incomplete: {raw.error.message}"
                out.maybe_delivered = True
                return out
            if not p.follow or raw.response.status_code not in REDIRECT_STATUSES:
                return out
            location = _raw_header(raw.response, "location")
            if not location:
                return out
            if hops >= self.config.executor.max_redirects:
                out.error_kind = ErrorKind.TOO_MANY_REDIRECTS
                out.error = f"more than {self.config.executor.max_redirects} redirects"
                return out
            try:
                target = resolve_location(url, location)
            except UrlBuildError as exc:
                out.error_kind, out.error = (
                    ErrorKind.PROTOCOL,
                    f"redirect not followed: {exc}",
                )
                return out
            scope = self.scope.check(target)
            if not scope.allowed:
                out.error_kind = ErrorKind.SCOPE_BLOCKED
                out.error = f"redirect to {scope.url} blocked: {scope.reason}"
                return out
            try:
                next_url = from_httpx_url(target)
            except (
                UrlBuildError
            ) as exc:  # pragma: no cover - scope check parsed it already
                out.error_kind, out.error = (
                    ErrorKind.PROTOCOL,
                    f"redirect not followed: {exc}",
                )
                return out
            if creds.query:
                # A server that echoes the API key into Location must not make
                # us carry it to another origin, or send it twice on this one
                # (it is re-attached below for same-origin hops).
                next_url = next_url.without_query_params(k for k, _ in creds.query)
            status = raw.response.status_code
            rewrites = (status == 303 and method != "HEAD") or (
                status in (301, 302) and method == "POST"
            )
            safety = self.safety.check_redirect(
                p.spec,
                self._path_spellings(next_url),
                origin=next_url.origin,
                keeps_body=not rewrites and body is not EMPTY_BODY,
            )
            if not safety.allowed:
                out.error_kind = safety.kind or ErrorKind.SAFETY_BLOCKED
                out.error = f"redirect to {next_url.display} blocked: {safety.reason}"
                return out
            if rewrites:
                method, body = "GET", EMPTY_BODY
            chain.append(url.display)
            url = next_url
            hops += 1
            hop_host = limiter.host(url.origin)

    async def _transmit(
        self, request: httpx.Request, deadline: float, max_bytes: int
    ) -> _Raw:
        """Send and read the (capped) body within ``deadline`` seconds."""
        client = self._require_client()

        async def run() -> _Raw:
            start = perf_counter()
            response = await client.send(request, stream=True, follow_redirects=False)
            ttfb = (perf_counter() - start) * 1000.0
            try:
                read = await read_body(response, max_bytes)
            finally:
                await response.aclose()
            error: ClassifiedError | None = None
            if read.error is not None:
                error = classify_exception(read.error) or ClassifiedError(
                    ErrorKind.PROTOCOL, f"protocol error: {read.error}", True
                )
            return _Raw(response, read.body, read.truncated, read.size, ttfb, error)

        return await asyncio.wait_for(run(), timeout=deadline)

    def _materialize(
        self,
        spec: RequestSpec,
        method: str,
        url: BuiltUrl,
        body: EncodedBody,
        creds: Credentials,
        *,
        strip: bool,
        timeout: httpx.Timeout,
        basic: str | None = None,
    ) -> tuple[httpx.Request, RequestRecord]:
        """Assemble headers/cookies/credentials and the redacted record.

        Precedence (later wins): defaults < URL credentials (``Authorization:
        Basic``) < ``target.headers`` < identity credentials < body content
        type < ``spec.headers``. URL credentials are those of the origin
        (default identity only), or ``basic`` (the fetched URL's own, for
        :meth:`fetch_text`, with any identity); never on a cross-origin hop
        (``strip``). Cookies merge by
        name with the same precedence: a ``Cookie`` in ``target.headers`` <
        identity cookies and session jar < ``spec.cookies``; only an explicit
        ``Cookie`` in ``spec.headers`` replaces the whole set.

        Credential-carrying ``target.headers`` are dropped with
        ``identity=None`` and on cross-origin redirects (``strip``). The
        user credentials among them (``Authorization``, ``Cookie``) belong to
        the ``default`` identity: another identity that brings credentials of
        its own (``user_b``) never carries them, so a cross-user request is
        never silently authenticated as the main user. Other credential
        headers (API-gateway keys) go with every identity.
        """
        entries: dict[str, tuple[str, str, bool]] = {}

        def put(name: str, value: str, credential: bool) -> None:
            entries[name.lower()] = (name, value, credential)

        put("User-Agent", self._user_agent, False)
        put("Accept", "*/*", False)
        put("Accept-Encoding", "gzip, deflate", False)
        no_creds = strip or spec.identity is None
        other_user = (
            creds.identity is not None
            and creds.identity != "default"
            and not creds.empty
        )
        target_cookies: list[tuple[str, str]] = []
        for name, value in self.config.target.headers.items():
            sensitive = is_sensitive_header(name)
            if sensitive and no_creds:
                continue
            lname = name.strip().lower()
            if other_user and lname in USER_CREDENTIAL_HEADERS:
                continue
            if lname == "cookie":
                target_cookies.extend(parse_cookie_header(value))
                continue
            put(name, value, sensitive)
        url_basic = None if no_creds or other_user else self._url_basic.get(url.origin)
        if basic is not None and not strip:
            url_basic = basic
        if url_basic is not None and "authorization" not in entries:
            put("Authorization", url_basic, True)
        for name, value in creds.headers:
            put(name, value, True)
        if body.content_type:
            put("Content-Type", body.content_type, False)
        for name, value in spec.headers.items():
            if strip and is_sensitive_header(name):
                continue
            put(name, value, False)

        cookies: dict[str, tuple[str, bool]] = {}
        if not strip:
            for name, value in target_cookies:
                cookies[name] = (value, True)
            for name, value in creds.cookies:
                cookies[name] = (value, True)
            for name, value in creds.jar_cookies_for(url.display):
                cookies[name] = (value, True)
            for name, value in spec.cookies.items():
                cookies[name] = (value, False)
        cookie_record: str | None = None
        if cookies and "cookie" not in entries:
            put(
                "Cookie",
                "; ".join(cookie_pair(n, v) for n, (v, _c) in cookies.items()),
                False,
            )
            cookie_record = "; ".join(
                f"{n}={REDACTED}" if cred else cookie_pair(n, v)
                for n, (v, cred) in cookies.items()
            )

        final_url = url
        masked_suffix = ""
        if creds.query and not strip:
            explicit = {k for k, _ in spec.query}
            extra = [(k, v) for k, v in creds.query if k not in explicit]
            final_url = url.with_query(extra)
            masked_suffix = "&".join(
                f"{encode_component(k)}={REDACTED}" for k, _ in extra
            )

        header_bytes = [
            encode_header(name, value) for name, value, _ in entries.values()
        ]
        request = httpx.Request(
            method,
            final_url.url,
            headers=header_bytes,
            content=body.content or None,
            extensions={"timeout": timeout.as_dict(), "target": final_url.target},
        )
        record_headers: list[tuple[str, str]] = []
        for raw_name, raw_value in request.headers.raw:
            name, value = _decode_header(raw_name), _decode_header(raw_value)
            lname = name.lower()
            if lname == "cookie" and cookie_record is not None:
                value = cookie_record
            elif lname in entries and entries[lname][2]:
                value = self.redactor.redact_header(name, value, credential=True)
            record_headers.append((name, value))
        record = RequestRecord(
            method=method,
            url=url.with_raw_query_suffix(masked_suffix),
            headers=record_headers,
            body=body.content[:RECORD_BODY_CAP].decode("utf-8", "replace"),
            body_truncated=len(body.content) > RECORD_BODY_CAP,
        )
        return request, self.redactor.redact_record(record)

    def _check_wire(self, request: httpx.Request) -> SafetyDecision:
        """Method overrides in ``request`` as built by :meth:`_materialize`.

        The request-target put on the wire (the ``target`` extension) and
        the final headers include ``target.headers`` and the identity's
        credentials, which :meth:`SafetyPolicy.check` never saw.
        """
        target = request.extensions.get("target")
        raw = target if isinstance(target, bytes) else request.url.raw_path
        query = raw.partition(b"?")[2].decode("latin-1")
        headers = [
            (_decode_header(name), _decode_header(value))
            for name, value in request.headers.raw
        ]
        return self.safety.check_wire(headers, query)

    def _response_record(
        self, raw: _Raw, url: BuiltUrl, chain: list[str]
    ) -> ResponseRecord:
        """The response as recorded: the scan's own secrets are masked.

        A target may reflect credentials (verbose error pages dumping request
        headers, ``Location: /items/?api_key=…``); everything downstream —
        checks, findings, reports, the run store, LLM prompts, the audit log —
        only ever sees this redacted record.
        """
        response = raw.response
        content_type = response.headers.get("content-type")
        record = ResponseRecord(
            status=response.status_code,
            reason=response.reason_phrase or "",
            http_version=response.http_version or "HTTP/1.1",
            headers=[
                (_decode_header(k), _decode_header(v)) for k, v in response.headers.raw
            ],
            body=decode_text(raw.body, content_type),
            body_truncated=raw.truncated,
            body_size=raw.size,
            final_url=url.display,
            redirect_chain=list(chain),
            elapsed_ms=round(raw.ttfb_ms, 3),
        )
        return self.redactor.redact_response(record)

    async def _dry_run(self, p: _Prepared) -> Exchange:
        try:
            creds = await self._auth.credentials(p.spec.identity, self._auth_send)
        except AuthError:
            creds = NO_CREDENTIALS
        request, record = self._materialize(
            p.spec,
            p.method,
            p.url,
            p.body,
            creds,
            strip=False,
            timeout=p.timeout,
            basic=p.basic,
        )
        wire = self._check_wire(request)
        if not wire.allowed:
            return self._refused(
                p.spec,
                wire.kind or ErrorKind.SAFETY_BLOCKED,
                wire.reason,
                p.url,
                p.method,
            )
        return Exchange(
            spec=self.redactor.redact_spec(p.spec),
            request=record,
            error_kind=ErrorKind.DRY_RUN,
            error="dry run: request not sent",
        )

    async def _fire_burst(
        self, ready: list[tuple[int, _Prepared]]
    ) -> list[tuple[int, Exchange]]:
        limiter = self._require_limiter()
        counts: dict[str, int] = {}
        for _, p in ready:
            counts[p.url.origin] = counts.get(p.url.origin, 0) + 1
        results: list[tuple[int, Exchange]] = []
        # One global permit for the whole burst, then the per-host permits in a
        # fixed order (a permit per origin would deadlock at max_concurrency=1).
        async with limiter.burst_slots(counts):
            staged: list[tuple[int, _Prepared, httpx.Request, RequestRecord]] = []
            for i, p in ready:
                try:
                    creds = await self._auth.credentials(
                        p.spec.identity, self._auth_send
                    )
                except AuthError as exc:
                    self._stats.raw.auth_failures += 1
                    results.append(
                        (
                            i,
                            self._refused(
                                p.spec,
                                ErrorKind.INVALID_REQUEST,
                                f"auth: {exc}",
                                p.url,
                                p.method,
                            ),
                        )
                    )
                    continue
                request, record = self._materialize(
                    p.spec,
                    p.method,
                    p.url,
                    p.body,
                    creds,
                    strip=False,
                    timeout=p.timeout,
                    basic=p.basic,
                )
                wire = self._check_wire(request)
                if not wire.allowed:
                    kind = wire.kind or ErrorKind.SAFETY_BLOCKED
                    results.append(
                        (i, self._refused(p.spec, kind, wire.reason, p.url, p.method))
                    )
                    continue
                staged.append((i, p, request, record))
            if not staged:
                return results
            go = asyncio.Event()
            all_waiting = asyncio.Event()
            waiting = 0

            async def fire(
                i: int, p: _Prepared, request: httpx.Request, record: RequestRecord
            ) -> tuple[int, Exchange]:
                nonlocal waiting
                waiting += 1
                if waiting == len(staged):
                    all_waiting.set()
                await go.wait()
                out = _Outcome(record=record, started_at=_utcnow(), wire_requests=1)
                self._stats.raw.sent += 1
                try:
                    raw = await self._transmit(request, p.deadline, p.max_bytes)
                except asyncio.TimeoutError:
                    out.fail(timeout_error(p.deadline))
                except Exception as exc:
                    classified = classify_exception(exc)
                    if classified is None:
                        raise
                    out.fail(classified)
                else:
                    out.response = self._response_record(raw, p.url, [])
                    if raw.error is not None:
                        out.error_kind = raw.error.kind
                        out.error = f"response body incomplete: {raw.error.message}"
                        return i, self._to_exchange(p, out, 1)
                    decision = self._retry.on_status(
                        method=p.method,
                        status=raw.response.status_code,
                        retry_after=out.response.header("retry-after"),
                        attempt=0,
                        allowed=False,
                    )
                    if decision.pause_host > 0:
                        # A burst is a deliberate rate-limit probe: a 429 it
                        # provokes holds this endpoint only, never the host.
                        state = self._throttles.setdefault(
                            self._endpoint_key(p), _Throttle()
                        )
                        state.until = max(
                            state.until, self._clock() + decision.pause_host
                        )
                    if decision.give_up is not None:
                        out.error_kind, out.error = decision.give_up, decision.reason
                return i, self._to_exchange(p, out, 1)

            tasks = [asyncio.ensure_future(fire(*item)) for item in staged]
            try:
                await all_waiting.wait()
                go.set()
                results.extend(await asyncio.gather(*tasks))
            except BaseException:
                for t in tasks:
                    t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
        return results

    # ------------------------------------------------------- authentication

    async def _auth_send(self, req: AuthRequest) -> AuthResponse:
        """Send a login/token request (scoped, safety-checked, rate-limited,
        budgeted, audited)."""
        self._require_client()
        try:
            url = build_url(self._base_url, req.url)
        except UrlBuildError as exc:
            raise AuthError(f"invalid authentication URL {req.url!r}: {exc}") from exc
        decision = self.scope.check(url.url)
        host_name = url.origin_url.raw_host.decode("ascii", "replace")
        if not decision.allowed and not (
            req.configured_url and not is_metadata_host(host_name)
        ):
            raise AuthError(
                f"authentication request to {decision.url} blocked: {decision.reason}"
            )
        headers: list[tuple[str, str]] = [
            ("User-Agent", self._user_agent),
            ("Accept", "*/*"),
        ]
        headers += [
            (n, v)
            for n, v in self.config.target.headers.items()
            if not is_sensitive_header(n)
        ]
        content: bytes | None = None
        if req.json_body is not None:
            content = json.dumps(req.json_body, ensure_ascii=False).encode("utf-8")
            headers.append(("Content-Type", "application/json"))
        elif req.form is not None:
            content = urlencode(req.form).encode("ascii")
            headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        headers += list(req.headers)
        merged: dict[str, tuple[str, str]] = {n.lower(): (n, v) for n, v in headers}
        await self._check_auth_safety(req, url, list(merged.values()))
        await self._require_limiter().host(url.origin).acquire_token()
        if not self.safety.try_reserve():
            raise AuthError("request budget exhausted during authentication")
        ex = self.config.executor
        timeout = httpx.Timeout(
            connect=ex.timeout.connect,
            read=ex.timeout.read,
            write=ex.timeout.read,
            pool=ex.timeout.total,
        )
        try:
            request = httpx.Request(
                req.method,
                url.url,
                headers=[encode_header(n, v) for n, v in merged.values()],
                content=content,
                extensions={"timeout": timeout.as_dict(), "target": url.target},
            )
        except InvalidRequestError as exc:
            raise AuthError(f"invalid authentication request: {exc}") from exc
        self._stats.raw.sent += 1
        self._stats.raw.auth_requests += 1
        t0 = perf_counter()
        error: ClassifiedError | None = None
        raw: _Raw | None = None
        try:
            raw = await self._transmit(request, ex.timeout.total, AUTH_MAX_BYTES)
        except asyncio.TimeoutError:
            error = timeout_error(ex.timeout.total)
        except Exception as exc:
            error = classify_exception(exc)
            if error is None:
                raise
        if raw is not None and raw.error is not None:
            error = raw.error  # an incomplete login answer is a failed login
        shown = self.redactor.redact_text(url.display)
        await self._audit_record(
            AuditEntry(
                seq=0,
                kind="auth",
                scan_id=self._scan_id,
                identity=req.identity or None,
                method=req.method,
                url=shown,
                status=raw.response.status_code if raw is not None else None,
                error_kind=(
                    error.kind.value if error is not None else ErrorKind.NONE.value
                ),
                error=(
                    self.redactor.redact_text(error.message)
                    if error is not None
                    else None
                ),
                attempts=1,
                wall_ms=round((perf_counter() - t0) * 1000.0, 3),
                elapsed_ms=round(raw.ttfb_ms, 3) if raw is not None else None,
                request_bytes=len(content or b""),
                response_bytes=raw.size if raw is not None else None,
                truncated=raw.truncated if raw is not None else False,
            )
        )
        if raw is None or error is not None:
            assert error is not None
            raise AuthError(
                f"authentication request to {shown} failed: {self.redactor.redact_text(error.message)}"
            )
        return AuthResponse(
            status=raw.response.status_code,
            headers=tuple(
                (_decode_header(k), _decode_header(v))
                for k, v in raw.response.headers.raw
            ),
            body=raw.body,
            url=url.display,
        )

    async def _check_auth_safety(
        self, req: AuthRequest, url: BuiltUrl, headers: list[tuple[str, str]]
    ) -> None:
        """Apply the safety policy to a login or token request.

        Authentication requests follow the same rules as scan requests:
        ``exclude_paths`` always, and in non-destructive mode no ``DELETE`` or
        ``PURGE``, no method override to them and no MCP ``tools/call`` to a
        tool that is not registered read-only (none is while the identities
        log in). A refused request is audited and fails the login.

        Raises:
            AuthError: the request is refused.
        """
        body: JsonBody | FormBody | None = None
        if req.json_body is not None:
            body = JsonBody(value=req.json_body)
        elif req.form is not None:
            body = FormBody(fields=list(req.form))
        method = req.method.strip().upper()
        spec = RequestSpec(
            method=method, path=req.url, headers=dict(headers), body=body
        )
        decision = self.safety.check(
            spec,
            method=method,
            paths=self._path_spellings(url),
            query=url.query,
            origin=url.origin,
        )
        if decision.allowed:
            return
        shown = self.redactor.redact_text(url.display)
        reason = self.redactor.redact_text(decision.reason)
        await self._audit_record(
            AuditEntry(
                seq=0,
                kind="auth",
                scan_id=self._scan_id,
                identity=req.identity or None,
                method=method,
                url=shown,
                error_kind=(decision.kind or ErrorKind.SAFETY_BLOCKED).value,
                error=reason,
            )
        )
        raise AuthError(
            f"authentication request {method} {shown} refused by the safety "
            f"policy: {reason}",
            hint="Login and token requests follow the same safety rules as the "
            "scan (safety.exclude_paths, non-destructive mode).",
        )

    # ------------------------------------------------------------- results

    def _refused(
        self,
        spec: RequestSpec,
        kind: ErrorKind,
        reason: str,
        url: BuiltUrl | None = None,
        method: str | None = None,
    ) -> Exchange:
        """An exchange for a request that was not sent."""
        shown = url.display if url is not None else spec.path
        record = RequestRecord(
            method=method or spec.method.strip().upper(),
            url=self.redactor.redact_text(shown),
        )
        return Exchange(
            spec=self.redactor.redact_spec(spec),
            request=record,
            error_kind=kind,
            error=self.redactor.redact_text(reason),
            attempts=0,
        )

    def _to_exchange(self, p: _Prepared, out: _Outcome, attempts: int) -> Exchange:
        return Exchange(
            spec=self.redactor.redact_spec(p.spec),
            request=out.record,
            response=out.response,
            error_kind=out.error_kind,
            error=self.redactor.redact_text(out.error) if out.error else None,
            attempts=attempts,
            started_at=out.started_at or _utcnow(),
        )

    async def _finish(self, exchange: Exchange, t0: float) -> Exchange:
        exchange.wall_ms = round((perf_counter() - t0) * 1000.0, 3)
        self._stats.record(exchange)
        if exchange.error_kind not in (ErrorKind.NONE, ErrorKind.DRY_RUN):
            logger.debug(
                "%s %s -> %s: %s",
                exchange.request.method if exchange.request else exchange.spec.method,
                exchange.request.url if exchange.request else exchange.spec.path,
                exchange.error_kind.value,
                exchange.error,
            )
        if self._audit is not None:
            entry = AuditEntry.from_exchange(exchange, seq=0, scan_id=self._scan_id)
            entry.tags = {
                k: self.redactor.redact_text(v) for k, v in entry.tags.items()
            }
            await self._audit_record(entry)
        return exchange

    async def _audit_record(self, entry: AuditEntry) -> None:
        if self._audit is None:
            return
        self._seq += 1
        entry.seq = self._seq
        try:
            await self._audit.record(entry)
        except OSError as exc:
            if not self._audit_warned:
                self._audit_warned = True
                logger.error("writing the audit log failed: %s", exc)


__all__ = ["MAX_BURST", "RAW_PATH_PARAMS_TAG", "HttpExecutor", "Interceptor"]
