"""Settings of ``chaos-kitten mcp``: the human-only safety controls.

Everything here comes from the command line of the person who starts the
server. Tool arguments sent by an agent can only *narrow* these limits (a
lower request budget, a shorter wait), never widen them.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from chaos_kitten.exceptions import ConfigError
from chaos_kitten.mcp_server.guard import Resolver, TargetGuard

#: Default request budget of one scan started through MCP.
DEFAULT_MAX_REQUESTS: Final = 5_000
#: Default time limit of one scan (seconds).
DEFAULT_MAX_DURATION: Final = 600.0
#: Default number of scans that may run at the same time.
DEFAULT_MAX_CONCURRENT_SCANS: Final = 2
#: Default seconds ``scan_api`` waits for the scan before returning "running".
#: Below the 60 s request timeout many MCP clients use, so the answer arrives
#: before the client gives up; ``get_scan(wait_seconds=...)`` follows longer scans.
DEFAULT_WAIT: Final = 50.0
#: Upper bound of any ``wait_seconds`` tool argument.
MAX_WAIT: Final = 600.0
#: Seconds past ``max_duration`` before a scan is cancelled by the watchdog.
DEFAULT_WATCHDOG_GRACE: Final = 30.0

_MAX_REQUESTS_CAP: Final = 1_000_000
_MAX_DURATION_CAP: Final = 24 * 3600.0
_MAX_CONCURRENT_CAP: Final = 16


@dataclass(frozen=True)
class McpServerSettings:
    """How the MCP server may scan (fixed for the life of the process).

    Args:
        allow_targets: ``--allow-target`` entries (host globs, IPs, CIDRs)
            allowed on top of loopback and private networks.
        allow_destructive: whether a scan may run in destructive mode (the
            agent must still ask for it per scan).
        max_requests: hard request budget per scan.
        max_duration: hard time limit per scan, in seconds.
        max_concurrent_scans: scans that may run at once; more are refused.
        data_dir: scan history directory (shared with the CLI and dashboard).
        workspace: directory that spec and config files must be inside
            (default: the current working directory).
        loopback_only: allow only loopback targets by default.
        default_wait: seconds ``scan_api`` waits for a result by default.
        watchdog_grace: seconds past ``max_duration`` after which a scan that
            is still running is cancelled.
        scan_defaults: configuration merged *under* every scan (``--config``:
            headers, identities whose secrets come from the environment, rate
            limits, a default spec). The agent's arguments override it, and
            the safety-relevant keys are always replaced by the values above.
            Its credentials (``auth.identities``, ``target.headers``,
            ``target.postman_environment``) are only used for scans of the
            origin of its ``target.base_url``.
    """

    allow_targets: tuple[str, ...] = ()
    allow_destructive: bool = False
    max_requests: int = DEFAULT_MAX_REQUESTS
    max_duration: float = DEFAULT_MAX_DURATION
    max_concurrent_scans: int = DEFAULT_MAX_CONCURRENT_SCANS
    data_dir: Path | None = None
    workspace: Path | None = None
    loopback_only: bool = False
    default_wait: float = DEFAULT_WAIT
    watchdog_grace: float = DEFAULT_WATCHDOG_GRACE
    scan_defaults: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not 1 <= self.max_requests <= _MAX_REQUESTS_CAP:
            raise ConfigError(
                f"--max-requests must be between 1 and {_MAX_REQUESTS_CAP}"
            )
        if not 1.0 <= self.max_duration <= _MAX_DURATION_CAP:
            raise ConfigError(
                f"--max-duration must be between 1 and {_MAX_DURATION_CAP:g} seconds"
            )
        if not 1 <= self.max_concurrent_scans <= _MAX_CONCURRENT_CAP:
            raise ConfigError(
                f"--max-concurrent-scans must be between 1 and {_MAX_CONCURRENT_CAP}"
            )
        if not 0.0 <= self.default_wait <= MAX_WAIT:
            raise ConfigError(
                f"the default wait must be between 0 and {MAX_WAIT:g} seconds"
            )
        if self.watchdog_grace < 0:
            raise ConfigError("the watchdog grace period cannot be negative")
        object.__setattr__(self, "allow_targets", tuple(self.allow_targets))

    def resolved_workspace(self) -> Path:
        """The workspace directory as an absolute, symlink-free path."""
        root = self.workspace if self.workspace is not None else Path.cwd()
        resolved = root.expanduser().resolve()
        if not resolved.is_dir():
            raise ConfigError(f"the workspace {resolved} is not a directory")
        return resolved

    def make_guard(self, *, resolver: Resolver | None = None) -> TargetGuard:
        """The :class:`TargetGuard` for these settings (raises :class:`ConfigError`)."""
        return TargetGuard.from_entries(
            self.allow_targets, loopback_only=self.loopback_only, resolver=resolver
        )


__all__ = [
    "DEFAULT_MAX_CONCURRENT_SCANS",
    "DEFAULT_MAX_DURATION",
    "DEFAULT_MAX_REQUESTS",
    "DEFAULT_WAIT",
    "DEFAULT_WATCHDOG_GRACE",
    "MAX_WAIT",
    "McpServerSettings",
]
