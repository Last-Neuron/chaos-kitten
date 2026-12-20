"""Suite-wide fixtures: a hermetic environment, a network guard and ``assert_fast``.

Every test runs

* with its own data directory (``CHAOS_KITTEN_HOME`` under ``tmp_path``) and
  without the developer's or the CI runner's LLM keys, Chaos Kitten settings,
  GitHub Actions variables, proxies and colour switches;
* with outbound networking blocked: connecting a socket to anything but
  loopback (``127.0.0.0/8``, ``::1``, ``localhost``) or a Unix socket fails the
  test, even when the code under test swallows the error. A test that really
  needs the network opts out with ``@pytest.mark.network``.

Regression tests that bound how long hostile input takes (ReDoS, quadratic
parsing, alias bombs ...) use the ``assert_fast`` fixture and the ``perf``
marker instead of their own ``time.perf_counter()`` arithmetic.

Area conftests (``tests/<area>/conftest.py``) add their own fixtures on top.
"""

from __future__ import annotations

import inspect
import ipaddress
import math
import os
import socket
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

# ------------------------------------------------------------------ environment

#: Variables removed by prefix: app settings, GitHub Actions and runner state.
ENV_PREFIXES = ("CHAOS_KITTEN_", "GITHUB_", "RUNNER_")

#: Variables removed by name.
ENV_NAMES = (
    # LLM providers: a real key must never turn an offline test into an API call.
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_ORG_ID",
    "OPENAI_PROJECT_ID",
    "OLLAMA_BASE_URL",
    "OLLAMA_HOST",
    # Colour: normalised to "not set" (pytest captures output, so no colour).
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR_FORCE",
    "TTY_COMPATIBLE",
    "TTY_INTERACTIVE",
    # Proxies: loopback test servers must be reached directly.
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


@pytest.fixture(autouse=True)
def _hermetic_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Strip host settings from ``os.environ`` and give the test its own data dir."""
    for name in list(os.environ):
        if name.startswith(ENV_PREFIXES) or name in ENV_NAMES:
            monkeypatch.delenv(name, raising=False)
    home = tmp_path / "chaos-kitten-home"
    monkeypatch.setenv("CHAOS_KITTEN_HOME", str(home))
    return home


# ---------------------------------------------------------------- network guard


class NetworkAccessBlocked(OSError):
    """Raised when a test connects to a non-loopback address."""


def is_loopback_host(host: object) -> bool:
    """Whether ``host`` (an IP literal or ``localhost``) is a loopback address."""
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    name = host.strip().strip("[]").split("%", 1)[0].rstrip(".").lower()
    if name == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


_INET_FAMILIES = frozenset({socket.AF_INET, socket.AF_INET6})


class NetworkGuard:
    """Blocks and records socket connections to non-loopback addresses."""

    def __init__(self) -> None:
        self.allowed = False
        self._violations: list[str] = []
        self._lock = threading.Lock()

    def check(self, api: str, family: int | None, address: Any) -> None:
        if self.allowed:
            return
        if family is not None and family not in _INET_FAMILIES:
            return  # Unix sockets, netlink, ...: not the network
        host = address[0] if isinstance(address, tuple) and address else address
        if is_loopback_host(host):
            return
        message = (
            f"{api}({address!r}): tests must not reach the network. Use "
            "httpx.MockTransport / httpx.ASGITransport or a server on 127.0.0.1, "
            "or mark the test with @pytest.mark.network."
        )
        with self._lock:
            self._violations.append(message)
        raise NetworkAccessBlocked(message)

    def take_violations(self) -> list[str]:
        with self._lock:
            found, self._violations = self._violations, []
        return found


@pytest.fixture(scope="session", autouse=True)
def _network_guard() -> Iterator[NetworkGuard]:
    """Patch the socket layer once per session (covers threads and asyncio)."""
    guard = NetworkGuard()
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex
    real_create_connection = socket.create_connection

    def connect(self: socket.socket, address: Any) -> None:
        guard.check("socket.connect", self.family, address)
        real_connect(self, address)

    def connect_ex(self: socket.socket, address: Any) -> int:
        guard.check("socket.connect_ex", self.family, address)
        return real_connect_ex(self, address)

    def create_connection(address: Any, *args: Any, **kwargs: Any) -> socket.socket:
        guard.check("socket.create_connection", None, address)
        return real_create_connection(address, *args, **kwargs)

    patch = pytest.MonkeyPatch()
    patch.setattr(socket.socket, "connect", connect)
    patch.setattr(socket.socket, "connect_ex", connect_ex)
    patch.setattr(socket, "create_connection", create_connection)
    try:
        yield guard
    finally:
        patch.undo()


@pytest.fixture(autouse=True)
def _no_network(
    request: pytest.FixtureRequest, _network_guard: NetworkGuard
) -> Iterator[None]:
    """Fail the test if it (or a fixture it uses) tried to leave loopback."""
    _network_guard.allowed = request.node.get_closest_marker("network") is not None
    try:
        yield
    finally:
        _network_guard.allowed = False
        violations = _network_guard.take_violations()
        if violations:
            pytest.fail("\n".join(violations), pytrace=False)


# ------------------------------------------------------------------ assert_fast

#: Default time budget for hostile input. Linear work on a few MiB takes
#: milliseconds; catastrophic backtracking or a blow-up takes seconds to
#: minutes, so 2 s keeps the protection without flaking on loaded CI runners.
FAST_BUDGET_S = 2.0
FAST_RUNS = 3


def _fail_slow(best: float, budget: float, runs: int, label: str) -> None:
    pytest.fail(
        f"{label} took {best:.2f}s at best over {runs} runs (budget {budget:.1f}s)",
        pytrace=True,
    )


def _label(fn: Callable[..., Any]) -> str:
    return getattr(fn, "__qualname__", None) or repr(fn)


def assert_fast(
    fn: Callable[[], Any], *, budget: float = FAST_BUDGET_S, runs: int = FAST_RUNS
) -> Any:
    """Assert that ``fn()`` finishes within ``budget`` seconds; return its result.

    ``fn`` runs up to ``runs`` times and the best time counts, so one slow run
    on a busy machine does not fail the test. It stops at the first run within
    budget. For an ``async def`` function, ``assert_fast`` returns an awaitable:
    ``result = await assert_fast(coro_fn)``.
    """
    if inspect.iscoroutinefunction(fn):
        return _assert_fast_async(fn, budget=budget, runs=runs)
    best = math.inf
    for _ in range(runs):
        started = time.perf_counter()
        result = fn()
        best = min(best, time.perf_counter() - started)
        if best <= budget:
            return result
    _fail_slow(best, budget, runs, _label(fn))


async def _assert_fast_async(
    fn: Callable[[], Awaitable[Any]], *, budget: float, runs: int
) -> Any:
    best = math.inf
    for _ in range(runs):
        started = time.perf_counter()
        result = await fn()
        best = min(best, time.perf_counter() - started)
        if best <= budget:
            return result
    _fail_slow(best, budget, runs, _label(fn))


@pytest.fixture(name="assert_fast")
def assert_fast_fixture() -> Callable[..., Any]:
    """The :func:`assert_fast` helper (use with ``@pytest.mark.perf``)."""
    return assert_fast


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tests that use ``assert_fast`` are timing tests: mark them ``perf``."""
    for item in items:
        if "assert_fast" in getattr(item, "fixturenames", ()):
            item.add_marker(pytest.mark.perf)
