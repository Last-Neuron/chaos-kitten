"""Named identities and the credentials they attach to requests.

Identities come from ``auth.identities`` in the configuration:

=============================  ==============================================
type                           credentials
=============================  ==============================================
``none``                       nothing
``bearer``                     ``Authorization: Bearer <token>``
``basic``                      ``Authorization: Basic base64(user:password)``
``api_key``                    ``<name>: <value>`` in a header, query or cookie
``cookie``                     static cookies
``oauth2_client_credentials``  token from ``token_url`` (client_secret_post),
                               cached until shortly before ``expires_in``
``login``                      a login request; the token is read from the
                               JSON response by dot path (``data.access_token``)
                               and/or session cookies are captured. Optional
                               TOTP code (``pyotp``, extra ``mfa``).
=============================  ==============================================

Guarantees:

* **Fail closed** — :meth:`AuthManager.bootstrap` raises
  :class:`~chaos_kitten.exceptions.AuthError` if any login/token request fails,
  so a scan never silently degrades to unauthenticated.
* Each identity has its **own cookie jar**, filled only by its own login; a
  ``Set-Cookie`` in an attack response never leaks into other requests.
* A ``401`` for a login/OAuth2 identity triggers **one** re-authentication
  (shared by all concurrent requests, and not repeated within
  :data:`REAUTH_MIN_INTERVAL` of the last login: a fresh token that still gets
  401 means "not allowed", not "expired").
* Tokens received from the target are validated (printable, bounded) before
  they are put into headers.
"""

from __future__ import annotations

import asyncio
import base64
import importlib
import ipaddress
import json
import logging
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

import httpx

from chaos_kitten.config.schema import AuthConfig, IdentityConfig
from chaos_kitten.exceptions import AuthError, ConfigError, DependencyError
from chaos_kitten.http.wire import parse_cookie_header
from chaos_kitten.models.common import ParamLocation

logger = logging.getLogger(__name__)

#: Do not log in again within this many seconds of the last login.
REAUTH_MIN_INTERVAL = 30.0
#: Refresh OAuth2 tokens this many seconds before they expire.
TOKEN_EXPIRY_SKEW = 30.0
DEFAULT_TOKEN_TTL = 3600.0
MAX_TOKEN_TTL = 86_400.0
MAX_TOKEN_LENGTH = 16_384
DEFAULT_TOTP_FIELD = "code"

Clock = Callable[[], float]
SecretCallback = Callable[[str], None]


# ------------------------------------------------------------------ data types


@dataclass(frozen=True)
class AuthRequest:
    """A request an identity needs sent (login, token endpoint)."""

    method: str
    url: str  # relative to the target, or absolute
    json_body: Any = None
    form: tuple[tuple[str, str], ...] | None = None
    headers: tuple[tuple[str, str], ...] = ()
    #: True for URLs the user configured explicitly (``token_url``): allowed even
    #: outside the scan scope (cloud metadata endpoints stay blocked).
    configured_url: bool = False
    identity: str = ""


@dataclass(frozen=True)
class AuthResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    url: str  # absolute URL that was requested

    def header(self, name: str) -> str | None:
        lname = name.lower()
        for k, v in self.headers:
            if k.lower() == lname:
                return v
        return None


#: Sends an :class:`AuthRequest`; raises :class:`AuthError` on transport failure.
AuthRequester = Callable[[AuthRequest], Awaitable[AuthResponse]]


@dataclass(frozen=True)
class Credentials:
    """What an identity attaches to one request."""

    identity: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    query: tuple[tuple[str, str], ...] = ()
    cookies: tuple[tuple[str, str], ...] = ()
    #: Session cookies captured at login (domain/path/secure-scoped).
    jar: httpx.Cookies | None = field(default=None, compare=False)
    generation: int = 0
    refreshable: bool = False
    #: URL of the login response that set the jar's cookies.
    jar_origin: str | None = None

    @property
    def empty(self) -> bool:
        return not (
            self.headers
            or self.query
            or self.cookies
            or (self.jar is not None and len(self.jar))
        )

    def jar_cookies_for(self, url: str) -> list[tuple[str, str]]:
        """Cookies from the session jar that apply to ``url``.

        Domain, path and expiry are honoured. ``Secure`` cookies are also sent
        to plain-http ``url`` when that cannot downgrade them: loopback hosts
        (browsers treat ``http://localhost`` as secure) and the very host that
        set them over plain http (an app behind a TLS-terminating proxy,
        scanned on its internal port) — never to another host.
        """
        if self.jar is None or not len(self.jar):
            return []
        try:
            probe = httpx.Request("GET", url)
        except (httpx.InvalidURL, ValueError):
            return []
        if probe.url.scheme == "http" and _secure_ok(probe.url, self.jar_origin):
            probe = httpx.Request("GET", probe.url.copy_with(scheme="https"))
        self.jar.set_cookie_header(probe)
        header = probe.headers.get("cookie")
        return parse_cookie_header(header) if header else []


def _secure_ok(url: httpx.URL, jar_origin: str | None) -> bool:
    """May ``Secure`` cookies go to plain-http ``url``? (see ``jar_cookies_for``)"""
    host = url.host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        if ipaddress.ip_address(host).is_loopback:
            return True
    except ValueError:
        pass
    if jar_origin is None:
        return False
    try:
        origin = httpx.URL(jar_origin)
    except (httpx.InvalidURL, ValueError):
        return False
    return origin.scheme == "http" and origin.host.lower().rstrip(".") == host


NO_CREDENTIALS = Credentials()


# ----------------------------------------------------------------- utilities


def import_pyotp() -> ModuleType:
    """Import :mod:`pyotp` or raise :class:`DependencyError` (extra ``mfa``)."""
    try:
        return importlib.import_module("pyotp")
    except ImportError as exc:
        raise DependencyError("TOTP MFA", "mfa") from exc


def extract_path(data: Any, path: str) -> Any:
    """Follow a dot path (``data.items.0.token``; leading ``$.`` allowed)."""
    p = path.strip()
    if p.startswith("$."):
        p = p[2:]
    current = data
    for part in (s for s in p.split(".") if s):
        if isinstance(current, Mapping):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list) and part.lstrip("-").isdigit():
            idx = int(part)
            if not -len(current) <= idx < len(current):
                return None
            current = current[idx]
        else:
            return None
    return current


#: Auth schemes a login API may put in front of the token (``"Bearer eyJ…"``).
TOKEN_SCHEMES = ("bearer", "token", "jwt")
_SCHEMED_TOKEN = re.compile(r"\s*([A-Za-z]{3,6})[ \t]+(\S+)\s*")


def split_token_scheme(value: Any) -> tuple[str | None, Any]:
    """``"Bearer abc"`` → ``("Bearer", "abc")``; anything else → ``(None, value)``.

    Only a known scheme word followed by exactly one token is split; the
    token is validated separately (:func:`validate_token`).
    """
    if isinstance(value, str) and len(value) <= MAX_TOKEN_LENGTH + 16:
        match = _SCHEMED_TOKEN.fullmatch(value)
        if match and match.group(1).lower() in TOKEN_SCHEMES:
            return match.group(1), match.group(2)
    return None, value


def validate_token(value: Any, what: str) -> str:
    """A token from a (hostile) server must be a short printable ASCII string."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise AuthError(f"{what} is not a string")
    token = str(value).strip()
    if not token:
        raise AuthError(f"{what} is empty")
    if len(token) > MAX_TOKEN_LENGTH:
        raise AuthError(f"{what} is longer than {MAX_TOKEN_LENGTH} characters")
    if any(not (0x21 <= ord(c) <= 0x7E) for c in token):
        raise AuthError(f"{what} contains whitespace, control or non-ASCII characters")
    return token


def _check_header_value(value: str, what: str) -> str:
    if any(c in value for c in "\r\n\x00"):
        raise ConfigError(f"{what} contains a line break or NUL")
    return value


def _parse_json(resp: AuthResponse, what: str) -> Any:
    try:
        return json.loads(resp.body.decode("utf-8", "replace") or "null")
    except (ValueError, RecursionError) as exc:
        raise AuthError(f"{what} did not return valid JSON") from exc


def _cookies_from(resp: AuthResponse) -> httpx.Cookies:
    jar = httpx.Cookies()
    try:
        response = httpx.Response(
            resp.status,
            headers=list(resp.headers),
            request=httpx.Request("GET", resp.url),
        )
        jar.extract_cookies(response)
    except (httpx.InvalidURL, ValueError):  # pragma: no cover - defensive
        pass
    return jar


def _jar_usable(jar: httpx.Cookies, url: str) -> bool:
    """Whether at least one captured cookie would be sent back to ``url``'s host."""
    try:
        base = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):  # pragma: no cover - defensive
        return True
    creds = Credentials(jar=jar, jar_origin=url)
    candidates = {url, str(base.copy_with(raw_path=b"/"))}
    for cookie in jar.jar:
        path = (cookie.path or "/").encode("ascii", "ignore") or b"/"
        try:
            candidates.add(str(base.copy_with(raw_path=path)))
        except (httpx.InvalidURL, ValueError):  # pragma: no cover - defensive
            continue
    return any(creds.jar_cookies_for(c) for c in candidates)


# ------------------------------------------------------------------ identities


class Identity:
    """Base class: a named set of credentials."""

    refreshable = False
    needs_bootstrap = False

    def __init__(self, name: str, kind: str) -> None:
        self.name = name
        self.kind = kind

    def secrets(self) -> list[str]:
        return []

    def check_dependencies(self) -> None:
        """Raise :class:`DependencyError` for missing optional packages."""

    async def bootstrap(self, send: AuthRequester) -> None:
        """Obtain credentials (network); raise :class:`AuthError` on failure."""

    async def credentials(self, send: AuthRequester) -> Credentials:
        return Credentials(identity=self.name)

    async def reauthenticate(self, send: AuthRequester, generation: int) -> bool:
        """Re-obtain credentials after a 401. Returns True if a retry makes sense."""
        return False

    def current_token(self) -> str | None:
        """The bare token this identity sends in a header right now, if any.

        ``None`` for identities without a header token (basic auth, cookies,
        query/cookie API keys, a login that only sets session cookies) and for
        network identities that have not logged in yet (dry run).
        """
        return None


class StaticIdentity(Identity):
    """``none``, ``bearer``, ``basic``, ``api_key`` and ``cookie`` identities."""

    def __init__(self, name: str, cfg: IdentityConfig) -> None:
        super().__init__(name, cfg.type)
        headers: list[tuple[str, str]] = []
        query: list[tuple[str, str]] = []
        cookies: list[tuple[str, str]] = []
        self._secrets: list[str] = []
        self._token: str | None = None
        what = f"credential of identity {name!r}"
        if cfg.type == "bearer" and cfg.token is not None:
            token = _check_header_value(cfg.token.get_secret_value().strip(), what)
            headers.append(("Authorization", f"Bearer {token}"))
            self._secrets.append(token)
            self._token = token or None
        elif (
            cfg.type == "basic"
            and cfg.username is not None
            and cfg.password is not None
        ):
            pwd = cfg.password.get_secret_value()
            raw = f"{cfg.username}:{pwd}".encode()
            encoded = base64.b64encode(raw).decode("ascii")
            headers.append(("Authorization", f"Basic {encoded}"))
            self._secrets += [pwd, encoded]
        elif cfg.type == "api_key" and cfg.name and cfg.value is not None:
            value = _check_header_value(cfg.value.get_secret_value(), what)
            if cfg.location == ParamLocation.QUERY:
                query.append((cfg.name, value))
            elif cfg.location == ParamLocation.COOKIE:
                cookies.append((cfg.name, value))
            else:
                headers.append((cfg.name, value))
                self._token = value.strip() or None
            self._secrets.append(value)
        elif cfg.type == "cookie":
            for cname, secret in cfg.cookies.items():
                value = _check_header_value(secret.get_secret_value(), what)
                cookies.append((cname, value))
                self._secrets.append(value)
        self._creds = Credentials(
            identity=name,
            headers=tuple(headers),
            query=tuple(query),
            cookies=tuple(cookies),
        )

    def secrets(self) -> list[str]:
        return list(self._secrets)

    async def credentials(self, send: AuthRequester) -> Credentials:
        return self._creds

    def current_token(self) -> str | None:
        """The ``bearer`` token or header ``api_key`` value."""
        return self._token


class _RefreshingIdentity(Identity):
    """Shared state for identities whose credentials come from the network."""

    refreshable = True
    needs_bootstrap = True

    def __init__(
        self, name: str, kind: str, *, clock: Clock, on_secret: SecretCallback | None
    ) -> None:
        super().__init__(name, kind)
        self._clock = clock
        self._on_secret = on_secret
        self._lock = asyncio.Lock()
        self._generation = 0
        self._obtained_at: float | None = None

    def _remember(self, secret: str) -> None:
        if self._on_secret is not None:
            self._on_secret(secret)

    async def _obtain(self, send: AuthRequester) -> None:
        raise NotImplementedError

    async def bootstrap(self, send: AuthRequester) -> None:
        async with self._lock:
            await self._obtain(send)
            self._generation += 1
            self._obtained_at = self._clock()

    async def reauthenticate(self, send: AuthRequester, generation: int) -> bool:
        async with self._lock:
            if generation != self._generation:
                return True  # somebody else refreshed already: retry with the new credentials
            if (
                self._obtained_at is not None
                and self._clock() - self._obtained_at < REAUTH_MIN_INTERVAL
            ):
                return False
            logger.info("re-authenticating identity %r after HTTP 401", self.name)
            await self._obtain(send)
            self._generation += 1
            self._obtained_at = self._clock()
            return True


class OAuth2ClientCredentialsIdentity(_RefreshingIdentity):
    """OAuth 2.0 client-credentials grant (RFC 6749 §4.4), token cached until expiry."""

    def __init__(
        self,
        name: str,
        cfg: IdentityConfig,
        *,
        clock: Clock,
        on_secret: SecretCallback | None,
    ) -> None:
        super().__init__(name, cfg.type, clock=clock, on_secret=on_secret)
        assert cfg.token_url and cfg.client_id and cfg.client_secret is not None
        self.token_url = cfg.token_url
        self._client_id = cfg.client_id
        self._client_secret = cfg.client_secret.get_secret_value()
        self._scope = cfg.scope
        self._token: str | None = None
        self._expires_at = 0.0
        self.token_requests = 0

    def secrets(self) -> list[str]:
        return [self._client_secret]

    async def _obtain(self, send: AuthRequester) -> None:
        form = [
            ("grant_type", "client_credentials"),
            ("client_id", self._client_id),
            ("client_secret", self._client_secret),
        ]
        if self._scope:
            form.append(("scope", self._scope))
        self.token_requests += 1
        resp = await send(
            AuthRequest(
                "POST",
                self.token_url,
                form=tuple(form),
                headers=(("Accept", "application/json"),),
                configured_url=True,
                identity=self.name,
            )
        )
        what = f"OAuth2 token request for identity {self.name!r}"
        if not 200 <= resp.status < 300:
            raise AuthError(
                f"{what} failed: HTTP {resp.status}",
                hint="Check token_url, client_id and client_secret.",
            )
        data = _parse_json(resp, what)
        if not isinstance(data, Mapping):
            raise AuthError(f"{what} returned no JSON object")
        token = validate_token(data.get("access_token"), f"{what}: access_token")
        ttl = DEFAULT_TOKEN_TTL
        raw_ttl = data.get("expires_in")
        if isinstance(raw_ttl, (int, float, str)) and not isinstance(raw_ttl, bool):
            try:
                ttl = float(raw_ttl)
            except ValueError:
                ttl = DEFAULT_TOKEN_TTL
        if not 0 < ttl < float("inf"):
            ttl = DEFAULT_TOKEN_TTL
        ttl = min(ttl, MAX_TOKEN_TTL)
        lifetime = max(ttl - TOKEN_EXPIRY_SKEW, ttl / 2)
        self._token = token
        self._expires_at = self._clock() + lifetime
        self._remember(token)

    async def credentials(self, send: AuthRequester) -> Credentials:
        if self._token is None:
            return Credentials(identity=self.name)  # not bootstrapped (dry run)
        if self._clock() >= self._expires_at:
            async with self._lock:
                if self._clock() >= self._expires_at:
                    logger.info(
                        "OAuth2 token of identity %r expired; refreshing", self.name
                    )
                    await self._obtain(send)
                    self._generation += 1
                    self._obtained_at = self._clock()
        assert self._token is not None
        return Credentials(
            identity=self.name,
            headers=(("Authorization", f"Bearer {self._token}"),),
            generation=self._generation,
            refreshable=True,
        )

    def current_token(self) -> str | None:
        """The access token (call :meth:`credentials` first to refresh it)."""
        return self._token


class LoginIdentity(_RefreshingIdentity):
    """Log in with a request; use the returned token and/or session cookies."""

    def __init__(
        self,
        name: str,
        cfg: IdentityConfig,
        *,
        clock: Clock,
        on_secret: SecretCallback | None,
    ) -> None:
        super().__init__(name, cfg.type, clock=clock, on_secret=on_secret)
        assert cfg.login is not None
        self.login = cfg.login
        self._totp_secret = (
            cfg.totp_secret.get_secret_value() if cfg.totp_secret is not None else None
        )
        _check_header_value(
            self.login.header_prefix, f"login header prefix of identity {name!r}"
        )
        self._token: str | None = None
        self._scheme: str | None = None
        self._jar: httpx.Cookies | None = None
        self._jar_origin: str | None = None
        self.logins = 0

    def secrets(self) -> list[str]:
        return [self._totp_secret] if self._totp_secret else []

    def check_dependencies(self) -> None:
        if self._totp_secret:
            import_pyotp()

    def _totp_code(self) -> str:
        pyotp = import_pyotp()
        try:
            return str(pyotp.TOTP(self._totp_secret).now())
        except Exception as exc:  # pyotp raises binascii.Error/ValueError/TypeError
            raise AuthError(
                f"invalid TOTP secret for identity {self.name!r}",
                hint="totp_secret must be the base32 seed shown when MFA was enrolled.",
            ) from exc

    async def _obtain(self, send: AuthRequester) -> None:
        login = self.login
        body: dict[str, Any] = dict(login.body)
        if self._totp_secret:
            body[login.totp_field or DEFAULT_TOTP_FIELD] = self._totp_code()
        elif login.totp_field:
            raise AuthError(
                f"identity {self.name!r} sets login.totp_field but has no totp_secret"
            )
        self.logins += 1
        resp = await send(
            AuthRequest(
                login.method.upper(),
                login.path,
                json_body=body,
                headers=(("Accept", "application/json"),),
                identity=self.name,
            )
        )
        what = f"login for identity {self.name!r}"
        if not 200 <= resp.status < 400:
            raise AuthError(
                f"{what} failed: HTTP {resp.status}",
                hint="Check the login path, body and credentials.",
            )
        jar = _cookies_from(resp)
        token: str | None = None
        scheme: str | None = None
        if 200 <= resp.status < 300 and resp.body.strip():
            try:
                data = json.loads(resp.body.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                data = None
            raw = extract_path(data, login.token_path) if data is not None else None
            if raw is not None:
                scheme, raw = split_token_scheme(raw)
                token = validate_token(raw, f"{what}: token at {login.token_path!r}")
        if token is None and not len(jar):
            raise AuthError(
                f"{what} returned no token at {login.token_path!r} and set no session cookie",
                hint="Set auth.identities.<name>.login.token_path to the token's location in the JSON response.",
            )
        for cookie in jar.jar:
            if cookie.value:
                self._remember(cookie.value)
        if token is None and not _jar_usable(jar, resp.url):
            raise AuthError(
                f"{what} set session cookies that would never be sent back to "
                f"{resp.url} (Domain/Path/Secure attributes do not match)",
                hint="Scan the origin the login cookie is issued for (e.g. https://…).",
            )
        self._token = token
        self._scheme = scheme if token is not None else None
        self._jar = jar
        self._jar_origin = resp.url
        if token:
            self._remember(token)

    def header_value(self, token: str) -> str:
        """``header_prefix + token``; a scheme the API returned with the token
        (``"Bearer eyJ…"``) is kept when ``header_prefix`` is empty."""
        prefix = self.login.header_prefix
        if not prefix.strip() and self._scheme:
            prefix = f"{self._scheme} "
        return f"{prefix}{token}"

    async def credentials(self, send: AuthRequester) -> Credentials:
        headers: tuple[tuple[str, str], ...] = ()
        if self._token:
            headers = ((self.login.header_name, self.header_value(self._token)),)
        return Credentials(
            identity=self.name,
            headers=headers,
            jar=self._jar,
            generation=self._generation,
            refreshable=self._token is not None or self._jar is not None,
            jar_origin=self._jar_origin,
        )

    def current_token(self) -> str | None:
        """The token extracted from the login response (``None``: cookies only)."""
        return self._token


# --------------------------------------------------------------------- manager


class AuthManager:
    """All identities of a scan."""

    def __init__(self, identities: Mapping[str, Identity]) -> None:
        self._identities = dict(identities)

    @classmethod
    def from_config(
        cls,
        auth: AuthConfig,
        *,
        clock: Clock = time.monotonic,
        on_secret: SecretCallback | None = None,
    ) -> AuthManager:
        identities: dict[str, Identity] = {}
        for name, cfg in auth.identities.items():
            if cfg.type == "oauth2_client_credentials":
                identities[name] = OAuth2ClientCredentialsIdentity(
                    name, cfg, clock=clock, on_secret=on_secret
                )
            elif cfg.type == "login":
                identities[name] = LoginIdentity(
                    name, cfg, clock=clock, on_secret=on_secret
                )
            else:
                identities[name] = StaticIdentity(name, cfg)
        return cls(identities)

    @property
    def names(self) -> list[str]:
        """Identities with credentials, ``default`` first."""
        names = [n for n, i in self._identities.items() if i.kind != "none"]
        return sorted(names, key=lambda n: (n != "default", n))

    def knows(self, name: str) -> bool:
        return name in self._identities

    def get(self, name: str) -> Identity | None:
        return self._identities.get(name)

    def secrets(self) -> list[str]:
        out: list[str] = []
        for ident in self._identities.values():
            out.extend(ident.secrets())
        return out

    def check_dependencies(self) -> None:
        for ident in self._identities.values():
            ident.check_dependencies()

    async def bootstrap(self, send: AuthRequester) -> None:
        """Log in every network-backed identity; raises :class:`AuthError` (fail closed)."""
        for ident in self._identities.values():
            if ident.needs_bootstrap:
                await ident.bootstrap(send)
                logger.info("identity %r authenticated (%s)", ident.name, ident.kind)

    async def credentials(self, name: str | None, send: AuthRequester) -> Credentials:
        """Credentials for ``name`` (``None`` or unknown ``default`` → none)."""
        if name is None:
            return NO_CREDENTIALS
        ident = self._identities.get(name)
        if ident is None:
            if name == "default":
                return NO_CREDENTIALS
            raise AuthError(f"unknown identity {name!r}")
        return await ident.credentials(send)

    async def current_token(self, name: str, send: AuthRequester) -> str | None:
        """The bare header token identity ``name`` currently sends (``None`` if none).

        Goes through :meth:`Identity.credentials` first, so an expired OAuth2
        token is refreshed exactly as it would be for a real request.

        Raises:
            AuthError: refreshing the identity's credentials failed.
        """
        ident = self._identities.get(name)
        if ident is None:
            return None
        await ident.credentials(send)
        return ident.current_token()

    async def reauthenticate(
        self, name: str, generation: int, send: AuthRequester
    ) -> bool:
        ident = self._identities.get(name)
        if ident is None or not ident.refreshable:
            return False
        return await ident.reauthenticate(send, generation)


__all__ = [
    "NO_CREDENTIALS",
    "REAUTH_MIN_INTERVAL",
    "AuthManager",
    "AuthRequest",
    "AuthRequester",
    "AuthResponse",
    "Credentials",
    "Identity",
    "LoginIdentity",
    "OAuth2ClientCredentialsIdentity",
    "StaticIdentity",
    "extract_path",
    "import_pyotp",
    "split_token_scheme",
    "validate_token",
]
