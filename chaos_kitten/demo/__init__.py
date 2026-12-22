"""The Vulnerable Kitten Lab, shipped with Chaos Kitten for demos and benchmarks.

Everything needed for ``chaos-kitten scan --demo`` and ``chaos-kitten demo``
works from an installed wheel, outside a source checkout:

* :func:`demo_spec_path` — the lab's OpenAPI document (package data);
* :func:`expected_findings_path` — the machine-readable ground truth
  (``expected_findings.yaml``) the end-to-end benchmark scores against;
* :func:`demo_config` — a ready-to-run :class:`~chaos_kitten.config.ChaosKittenConfig`
  for a lab at ``base_url`` (identities ``default`` = alice, ``user_b`` = bob);
* :func:`create_app`, :func:`run_lab`, :func:`start_lab_server` — the lab
  itself (needs Flask: ``pip install 'chaos-kitten[demo]'``; without it they
  raise :class:`~chaos_kitten.exceptions.DependencyError`).

Importing this package never imports Flask or the configuration models, so it
stays cheap and works in the minimal lab container.

.. warning:: The lab is intentionally vulnerable. It binds ``127.0.0.1`` and
   refuses other addresses unless explicitly allowed.
"""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from chaos_kitten.config.schema import ChaosKittenConfig

#: Where ``chaos-kitten demo`` serves the lab and ``scan --demo`` looks for it.
DEMO_BASE_URL: Final = "http://127.0.0.1:5000"
#: The lab's static demo bearer tokens (identity name → token).
DEMO_IDENTITIES: Final = {
    "default": "alice-token",
    "user_b": "bob-token",
    "admin": "admin-token",
}
#: Hosts the demo configuration may contact (the target host is always allowed).
DEMO_ALLOWED_DOMAINS: Final = ("localhost", "127.0.0.1", "::1")
#: The lab's MCP (Streamable HTTP) endpoints: ``/mcp`` (vulnerable, no auth)
#: and ``/mcp-secure`` (the bearer-protected safe control).
DEMO_MCP_ENDPOINTS: Final = ("/mcp", "/mcp-secure")

_HERE: Final = Path(__file__).resolve().parent


def demo_spec_path() -> Path:
    """Path of the lab's OpenAPI 3.0 document (``openapi.yaml``, package data)."""
    return _HERE / "openapi.yaml"


def expected_findings_path() -> Path:
    """Path of the lab's ground truth (``expected_findings.yaml``, package data)."""
    return _HERE / "expected_findings.yaml"


def demo_config(base_url: str = DEMO_BASE_URL, **overrides: Any) -> ChaosKittenConfig:
    """A validated configuration that scans the lab at ``base_url``.

    * spec: the bundled :func:`demo_spec_path`, plus the lab's two MCP servers
      (:data:`DEMO_MCP_ENDPOINTS`: ``/mcp`` and the authenticated ``/mcp-secure``);
    * identities: ``default`` = alice (``alice-token``), ``user_b`` = bob
      (``bob-token``), which enables cross-user BOLA checks; ``admin``
      (``admin-token``, ``role: admin``) confirms administrator functions;
    * scope: the target plus ``localhost`` / ``127.0.0.1`` / ``::1`` only,
      non-destructive, 5000-request budget;
    * fast local limits (50 req/s, 8 concurrent), no redirect following (the
      open-redirect check must see the ``302``);
    * fully offline: ``llm.provider = "none"``;
    * reports: HTML and JSON, every confidence level.

    ``overrides`` are deep-merged into the configuration before validation
    (e.g. ``demo_config(url, scan={"intensity": "high"})``).
    """
    from chaos_kitten.config.loader import deep_merge
    from chaos_kitten.config.schema import ChaosKittenConfig

    raw: dict[str, Any] = {
        "version": 1,
        "target": {
            "base_url": base_url,
            "spec": str(demo_spec_path()),
            "spec_format": "openapi",
            "mcp_endpoints": list(DEMO_MCP_ENDPOINTS),
        },
        "auth": {
            "identities": {
                name: {
                    "type": "bearer",
                    "token": token,
                    "role": "admin" if name == "admin" else "user",
                }
                for name, token in DEMO_IDENTITIES.items()
            }
        },
        "executor": {
            "max_concurrency": 8,
            "per_host_concurrency": 8,
            "rate_limit": 50,
            "burst": 20,
            "timeout": {"connect": 5, "read": 15, "total": 30},
            "follow_redirects": False,
        },
        "safety": {
            "allowed_domains": list(DEMO_ALLOWED_DOMAINS),
            "destructive_mode": False,
            "max_requests": 5000,
            "max_duration": 900,
        },
        "scan": {"intensity": "medium"},
        "llm": {"provider": "none"},
        "reporting": {"formats": ["html", "json"], "min_confidence": "tentative"},
    }
    if overrides:
        raw = deep_merge(raw, overrides)
    return ChaosKittenConfig.model_validate(raw)


def is_loopback_url(base_url: str) -> bool:
    """Whether ``base_url`` points at ``localhost`` or a loopback IP address."""
    try:
        host = (urlsplit(base_url).hostname or "").strip("[]")
    except ValueError:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_app(data_dir: str | os.PathLike[str] | None = None) -> Any:
    """Create a fresh lab Flask application (see :func:`chaos_kitten.demo.lab.create_app`).

    Raises:
        DependencyError: Flask is not installed (``pip install 'chaos-kitten[demo]'``).
    """
    from chaos_kitten.demo import lab

    return lab.create_app(data_dir)


def run_lab(
    host: str = "127.0.0.1",
    port: int = 5000,
    *,
    allow_remote: bool = False,
    data_dir: str | os.PathLike[str] | None = None,
    announce: Any = None,
) -> None:
    """Serve the lab in the foreground (see :func:`chaos_kitten.demo.lab.run_lab`).

    Raises:
        DependencyError: Flask is not installed.
        ValueError: non-loopback ``host`` without ``allow_remote``, or a bad port.
    """
    from chaos_kitten.demo import lab

    lab.run_lab(
        host, port, allow_remote=allow_remote, data_dir=data_dir, announce=announce
    )


def start_lab_server(**kwargs: Any) -> Any:
    """Start the lab on an ephemeral loopback port in a background thread.

    See :func:`chaos_kitten.demo.lab.start_lab_server`; returns a ``LabServer``
    (context manager with ``.url`` and ``.shutdown()``).
    """
    from chaos_kitten.demo import lab

    return lab.start_lab_server(**kwargs)


__all__ = [
    "DEMO_ALLOWED_DOMAINS",
    "DEMO_BASE_URL",
    "DEMO_IDENTITIES",
    "DEMO_MCP_ENDPOINTS",
    "create_app",
    "demo_config",
    "demo_spec_path",
    "expected_findings_path",
    "is_loopback_url",
    "run_lab",
    "start_lab_server",
]
