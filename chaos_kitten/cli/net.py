"""The CLI's own (tiny) network helpers: reachability probes and spec downloads.

Scans never use these: the engine sends every request through its scoped,
rate-limited executor. These helpers serve commands that run *outside* a scan:

* :func:`probe` — "is anything listening there?" for ``scan --demo`` and
  ``doctor --target`` (one ``GET``, short timeout, no redirects);
* :func:`fetch_text` — download a spec for ``chaos-kitten diff`` with a size
  cap.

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

import httpx

from chaos_kitten._version import __version__
from chaos_kitten.exceptions import SpecError

USER_AGENT: Final = f"chaos-kitten/{__version__}"
MAX_SPEC_BYTES: Final = 10 * 1024 * 1024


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


async def fetch_text(
    url: str,
    *,
    timeout: float = 30.0,
    max_bytes: int = MAX_SPEC_BYTES,
    transport: httpx.AsyncBaseTransport | None = None,
) -> str:
    """Download ``url`` as text (at most ``max_bytes``; up to 5 redirects).

    Raises:
        SpecError: HTTP error status, transport error, or a body over the cap.
    """
    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            max_redirects=5,
            trust_env=False,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json, application/yaml, text/*",
            },
            transport=transport,
        ) as client:
            async with client.stream("GET", url) as response:
                if response.status_code >= 400:
                    raise SpecError(
                        f"could not download {url}: HTTP {response.status_code}"
                    )
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        raise SpecError(
                            f"{url} is larger than {max_bytes // (1024 * 1024)} MiB",
                            hint="Download it and pass the local file instead.",
                        )
                    chunks.append(chunk)
                encoding = response.encoding or "utf-8"
    except SpecError:
        raise
    except httpx.HTTPError as exc:
        raise SpecError(
            f"could not download {url}: {type(exc).__name__}: {_reason(exc)}"
        ) from exc
    try:
        codecs.lookup(encoding)
    except LookupError:
        encoding = "utf-8"
    return b"".join(chunks).decode(encoding, errors="replace")


__all__ = [
    "MAX_SPEC_BYTES",
    "PROBE",
    "USER_AGENT",
    "ProbeResult",
    "fetch_text",
    "probe",
]
