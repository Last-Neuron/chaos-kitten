"""The CLI's own (tiny) network helpers: reachability probes and spec downloads.

Scans never use these: the engine sends every request through its scoped,
rate-limited executor. These helpers serve commands that run *outside* a scan:

* :func:`probe` — "is anything listening there?" for ``scan --demo`` and
  ``doctor --target`` (one ``GET``, short timeout, no redirects);
* :func:`fetch_text` — download a spec for ``chaos-kitten diff`` with a size
  cap. Cloud metadata / link-local addresses are refused, whether named
  literally or reached through a host name that resolves to one: redirects
  are followed by hand and every connection (each hop) is pinned to an
  address vetted at connect time (:mod:`chaos_kitten.http.pinning`).
  Loopback and private addresses stay allowed. Credentials in the URL's
  userinfo are sent to that origin only and never shown in a message.

Both ignore proxy environment variables and ``.netrc`` (``trust_env=False``),
like the scanner itself. Tests replace :data:`PROBE` / call with an
``httpx.MockTransport``.
"""

from __future__ import annotations

import codecs
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final
from urllib.parse import urljoin

import httpx

from chaos_kitten._version import __version__
from chaos_kitten.exceptions import SpecError
from chaos_kitten.http.pinning import PinnedTransport, Resolver, blocked_reason
from chaos_kitten.http.scope import is_metadata_host, same_origin
from chaos_kitten.url_credentials import mask_url_credentials

USER_AGENT: Final = f"chaos-kitten/{__version__}"
MAX_SPEC_BYTES: Final = 10 * 1024 * 1024
MAX_REDIRECTS: Final = 5
_REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class ProbeResult:
    """Outcome of :func:`probe`: ``ok`` means an HTTP response came back."""

    ok: bool
    url: str
    status: int | None = None
    error: str | None = None
    elapsed_ms: float | None = None

    def describe(self) -> str:
        if self.ok:
            timing = (
                f" in {self.elapsed_ms:.0f} ms" if self.elapsed_ms is not None else ""
            )
            return f"HTTP {self.status}{timing}"
        return self.error or "no response"


def probe(
    url: str,
    *,
    timeout: float = 3.0,
    verify: bool = True,
    transport: httpx.BaseTransport | None = None,
) -> ProbeResult:
    """Send one ``GET`` to ``url``; any HTTP response (even 4xx/5xx) counts as reachable."""
    started = time.perf_counter()
    try:
        with httpx.Client(
            timeout=timeout,
            verify=verify,
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": USER_AGENT},
            transport=transport,
        ) as client:
            response = client.get(url)
    except httpx.TimeoutException:
        return ProbeResult(False, url, error=f"timed out after {timeout:g}s")
    except httpx.ConnectError as exc:
        return ProbeResult(False, url, error=f"connection failed ({_reason(exc)})")
    except (httpx.HTTPError, ValueError) as exc:
        return ProbeResult(False, url, error=f"{type(exc).__name__}: {_reason(exc)}")
    elapsed = (time.perf_counter() - started) * 1000
    return ProbeResult(True, url, status=response.status_code, elapsed_ms=elapsed)


def _reason(exc: BaseException) -> str:
    text = str(exc).strip() or type(exc).__name__
    return text[:200]


#: Replaced by tests: ``monkeypatch.setattr(net, "PROBE", fake)``.
PROBE: Callable[..., ProbeResult] = probe


def _checked_url(url: str) -> httpx.URL:
    """``url`` as an :class:`httpx.URL`; refuses other schemes and metadata hosts."""
    try:
        parsed = httpx.URL(url)
    except (httpx.InvalidURL, ValueError) as exc:
        raise SpecError(
            mask_url_credentials(f"invalid URL {url!r}: {_reason(exc)}")
        ) from exc
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise SpecError(f"{mask_url_credentials(url)} is not an absolute http(s) URL")
    if is_metadata_host(parsed.host):
        raise SpecError(f"refusing to fetch a cloud metadata address ({parsed.host})")
    return parsed


def _next_hop(current: httpx.URL, location: str | None, first: httpx.URL) -> httpx.URL:
    if not location:
        raise SpecError(
            f"{mask_url_credentials(str(current))} answered a redirect without a "
            "Location"
        )
    target = _checked_url(urljoin(str(current), location))
    if not same_origin(target, first):
        if target.userinfo:  # credentials only ever go to the URL's own origin
            target = target.copy_with(userinfo=b"")
    elif first.userinfo and not target.userinfo:
        target = target.copy_with(userinfo=first.userinfo)
    return target


async def fetch_text(
    url: str,
    *,
    timeout: float = 30.0,
    max_bytes: int = MAX_SPEC_BYTES,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: Resolver | None = None,
) -> str:
    """Download ``url`` as text (at most ``max_bytes``; up to 5 redirects).

    Each hop is checked (http(s) only, no cloud metadata address) and, unless
    a ``transport`` is given (tests), connected through
    :class:`~chaos_kitten.http.pinning.PinnedTransport` (``resolver`` is its
    name resolution).

    Raises:
        SpecError: refused URL or redirect, HTTP error status, transport
            error, too many redirects, or a body over the cap.
    """
    shown = mask_url_credentials(url)
    current = first = _checked_url(url)
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json, application/yaml, text/*",
            },
            transport=transport or PinnedTransport(resolver=resolver),
        ) as client:
            for _ in range(MAX_REDIRECTS + 1):
                async with client.stream("GET", current) as response:
                    if response.status_code in _REDIRECT_STATUSES:
                        current = _next_hop(
                            current, response.headers.get("location"), first
                        )
                        continue
                    if response.status_code >= 400:
                        raise SpecError(
                            f"could not download {shown}: HTTP {response.status_code}"
                        )
                    chunks: list[bytes] = []
                    size = 0
                    async for chunk in response.aiter_bytes():
                        size += len(chunk)
                        if size > max_bytes:
                            raise SpecError(
                                f"{shown} is larger than {max_bytes // (1024 * 1024)} MiB",
                                hint="Download it and pass the local file instead.",
                            )
                        chunks.append(chunk)
                    encoding = response.encoding or "utf-8"
                    break
            else:
                raise SpecError(f"too many redirects while downloading {shown}")
    except SpecError:
        raise
    except httpx.HTTPError as exc:
        blocked = blocked_reason(exc)
        if blocked is not None:
            raise SpecError(blocked) from exc
        raise SpecError(
            mask_url_credentials(
                f"could not download {shown}: {type(exc).__name__}: {_reason(exc)}"
            )
        ) from exc
    try:
        codecs.lookup(encoding)
    except LookupError:
        encoding = "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")


__all__ = [
    "MAX_REDIRECTS",
    "MAX_SPEC_BYTES",
    "PROBE",
    "USER_AGENT",
    "ProbeResult",
    "fetch_text",
    "probe",
]
