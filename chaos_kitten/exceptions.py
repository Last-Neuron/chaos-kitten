"""Exception hierarchy.

Every error the tool raises on purpose derives from :class:`ChaosKittenError`,
so callers (the CLI, the API server, library users) can catch one type and
present a clean message instead of a traceback.
"""

from __future__ import annotations


class ChaosKittenError(Exception):
    """Base class for all Chaos Kitten errors."""

    #: Process exit code the CLI uses when this error aborts a command.
    exit_code: int = 2

    def __init__(self, message: str = "", *, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint

    def __str__(self) -> str:
        return self.message


class ConfigError(ChaosKittenError):
    """The configuration file or CLI options are invalid."""


class SpecError(ChaosKittenError):
    """An API specification could not be loaded or understood."""


class AddressError(ChaosKittenError):
    """A web address is not one that Chaos Kitten downloads from."""


class FetchError(ChaosKittenError):
    """A file could not be downloaded, or is not what it should be."""

    exit_code = 3


class ProfileError(ChaosKittenError):
    """An attack profile is invalid."""


class AuthError(ChaosKittenError):
    """Authentication against the target failed (scans fail closed)."""


class ScopeError(ChaosKittenError):
    """A request or URL is outside the allowed scope."""


class DependencyError(ChaosKittenError):
    """An optional dependency (extra) required for a feature is missing."""

    def __init__(self, feature: str, extra: str) -> None:
        super().__init__(
            f"{feature} requires an optional dependency.",
            hint=f"Install it with: pip install 'chaos-kitten[{extra}]'",
        )
        self.feature = feature
        self.extra = extra


class ReportError(ChaosKittenError):
    """A report could not be generated."""


class ScanError(ChaosKittenError):
    """A scan could not be started or was aborted.

    ``failure`` optionally classifies the problem for
    :attr:`chaos_kitten.models.scan.ScanResult.failure`
    (``"target_unreachable"``, ``"no_endpoints"``, ``"spec"`` …); the engine
    treats an unclassified :class:`ScanError` as ``"internal"``.
    """

    def __init__(
        self, message: str = "", *, hint: str | None = None, failure: str | None = None
    ) -> None:
        super().__init__(message, hint=hint)
        self.failure = failure


class LLMError(ChaosKittenError):
    """The LLM provider failed or returned unusable output."""


# Backwards-compatible aliases (pre-1.0 names).
ChaosKittenConfigError = ConfigError
ChaosKittenParsingError = SpecError
ChaosKittenReportingError = ReportError
ChaosKittenNetworkError = ScanError

__all__ = [
    "AddressError",
    "AuthError",
    "ChaosKittenConfigError",
    "ChaosKittenError",
    "ChaosKittenNetworkError",
    "ChaosKittenParsingError",
    "ChaosKittenReportingError",
    "ConfigError",
    "DependencyError",
    "FetchError",
    "LLMError",
    "ProfileError",
    "ReportError",
    "ScanError",
    "ScopeError",
    "SpecError",
]
