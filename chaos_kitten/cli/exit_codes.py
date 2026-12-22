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
                         internal error), or, with ``--fail-on``, an endpoint
                         could not be tested for BOLA
``130`` ``INTERRUPTED``  Ctrl+C, SIGTERM or SIGHUP (``docker stop``, a CI
                         timeout); partial reports are still written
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


#: ``ScanResult.failure`` kinds caused by the user's setup rather than by the
#: target or the scan itself. Such failures exit with :attr:`ExitCode.USAGE`,
#: like the same problem detected before the scan started; the others
#: (``target_unreachable``, ``no_endpoints``, ``internal``) exit with
#: :attr:`ExitCode.INCOMPLETE`.
SETUP_FAILURES: frozenset[str] = frozenset({"auth", "spec", "config"})

#: Fallback for results stored before ``ScanResult.failure`` existed: prefixes
#: of the first ``ScanResult.errors`` entry the engine wrote for setup failures.
SETUP_FAILURE_PREFIXES: tuple[str, ...] = (
    "authentication failed",
    "could not load the api specification",
)


def is_setup_failure(result: ScanResult) -> bool:
    """Whether a ``FAILED`` result was caused by an auth, spec or config problem.

    Uses the engine's structured ``result.failure``; only results without it
    (stored by older versions) are classified by their first error message.
    """
    if result.status is not ScanStatus.FAILED:
        return False
    if result.failure is not None:
        return result.failure in SETUP_FAILURES
    if not result.errors:
        return False
    return result.errors[0].strip().lower().startswith(SETUP_FAILURE_PREFIXES)


def scan_exit_code(
    result: ScanResult,
    fail_on: Severity | None,
    *,
    interrupted: bool = False,
    fail_on_untested: bool = True,
) -> ExitCode:
    """Map a finished scan to its exit code.

    Precedence: interrupted or cancelled (130) > setup failure (2) > failed or
    incomplete (3) > a finding at or above ``fail_on`` (1) > an endpoint that
    could not be tested (3) > ok (0). A scan that did not complete never exits
    ``0``, even without findings: zero coverage must not pass a CI gate. For
    the same reason a gate (``fail_on``) does not pass while an endpoint got no
    answer from the two-user test, unless ``fail_on_untested`` is off. It is
    not ``1``: nothing was found, and the fix is in the setup, not in the API.
    """
    if interrupted or result.status is ScanStatus.CANCELLED:
        return ExitCode.INTERRUPTED
    if result.status is ScanStatus.FAILED:
        return ExitCode.USAGE if is_setup_failure(result) else ExitCode.INCOMPLETE
    if result.status is not ScanStatus.COMPLETED:
        return ExitCode.INCOMPLETE
    if result.exceeds(fail_on):
        return ExitCode.FINDINGS
    if fail_on is not None and fail_on_untested and result.untested(blocking=True):
        return ExitCode.INCOMPLETE
    return ExitCode.OK


__all__ = [
    "SETUP_FAILURES",
    "SETUP_FAILURE_PREFIXES",
    "ExitCode",
    "is_setup_failure",
    "scan_exit_code",
]
