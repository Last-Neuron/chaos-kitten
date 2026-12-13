"""Process exit codes of the ``chaos-kitten`` command (a stable CI contract).

======  ===============  ====================================================
code    name             meaning
======  ===============  ====================================================
``0``   ``OK``           success; no finding reached ``--fail-on``
``1``   ``FINDINGS``     at least one finding at or above ``--fail-on``
``2``   ``USAGE``        bad flags, invalid config, unreadable spec, failed
                         authentication, missing optional dependency
``3``   ``INCOMPLETE``   the scan failed or stopped early (budget, time
                         limit, nothing to test, unreachable target, or an
                         internal error)
``130`` ``INTERRUPTED``  Ctrl+C (partial reports are still written)
======  ===============  ====================================================
"""

from __future__ import annotations

from enum import IntEnum

from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult, ScanStatus


class ExitCode(IntEnum):
    """Exit codes; see the module docstring."""

    OK = 0
    FINDINGS = 1
    USAGE = 2
    INCOMPLETE = 3
    INTERRUPTED = 130


#: Prefixes of ``ScanResult.errors`` entries that the engine writes when a scan
#: FAILED because of the user's setup rather than the target or the scan
#: itself (see ``ScanEngine._fail`` and ``DiscoveryPhase._load_spec``). Such
#: failures exit with :attr:`ExitCode.USAGE`, like the same problem detected
#: before the scan started.
SETUP_FAILURE_PREFIXES: tuple[str, ...] = (
    "authentication failed",
    "could not load the api specification",
)


def is_setup_failure(result: ScanResult) -> bool:
    """Whether a ``FAILED`` result was caused by a spec or authentication problem."""
    if result.status is not ScanStatus.FAILED or not result.errors:
        return False
    return result.errors[0].strip().lower().startswith(SETUP_FAILURE_PREFIXES)


def scan_exit_code(
    result: ScanResult, fail_on: Severity | None, *, interrupted: bool = False
) -> ExitCode:
    """Map a finished scan to its exit code.

    Precedence: interrupted or cancelled (130) > setup failure (2) > failed or
    incomplete (3) > a finding at or above ``fail_on`` (1) > ok (0). A scan
    that did not complete never exits ``0``, even without findings: zero
    coverage must not pass a CI gate.
    """
    if interrupted or result.status is ScanStatus.CANCELLED:
        return ExitCode.INTERRUPTED
    if result.status is ScanStatus.FAILED:
        return ExitCode.USAGE if is_setup_failure(result) else ExitCode.INCOMPLETE
    if result.status is not ScanStatus.COMPLETED:
        return ExitCode.INCOMPLETE
    return ExitCode.FINDINGS if result.exceeds(fail_on) else ExitCode.OK


__all__ = [
    "SETUP_FAILURE_PREFIXES",
    "ExitCode",
    "is_setup_failure",
    "scan_exit_code",
]
