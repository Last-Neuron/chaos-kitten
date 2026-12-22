"""Scan options → validated configuration.

Precedence (lowest to highest)::

    schema defaults < config file < environment variables < command-line flags

Every scan flag defaults to ``None`` (or ``False`` for on/off switches that
only ever turn a feature on), so a flag that is not given never overrides the
config file. Environment variables are read by typer for the options that
declare one (``CHAOS_KITTEN_TARGET`` …) and therefore sit between the file
and explicit flags.

Everything here is pure and offline: :func:`resolve_scan_config` and
:func:`preflight` run before any network I/O, so a typo, an unknown report
format or a missing extra fails in milliseconds with exit code 2.
"""

from __future__ import annotations

import importlib.util
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from pydantic import ValidationError

from chaos_kitten.cli.errors import UsageError
from chaos_kitten.config.loader import (
    DEFAULT_CONFIG_FILE,
    deep_merge,
    expand_env,
    format_validation_error,
    load_config_dict,
    migrate_legacy,
)
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import (
    ConfigError,
    DependencyError,
    ProfileError,
    ReportError,
    SpecError,
)
from chaos_kitten.models.common import Severity
from chaos_kitten.url_credentials import mask_url_credentials

# ---------------------------------------------------------------------- choices


class Intensity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"


class FailOn(str, Enum):
    none = "none"
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    def severity(self) -> Severity | None:
        return None if self is FailOn.none else Severity(self.value)


class MinConfidence(str, Enum):
    tentative = "tentative"
    firm = "firm"
    certain = "certain"


class LLMProviderChoice(str, Enum):
    none = "none"
    auto = "auto"
    anthropic = "anthropic"
    openai = "openai"
    ollama = "ollama"


# ---------------------------------------------------------------------- headers

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def parse_header(text: str) -> tuple[str, str]:
    """Parse ``"Name: value"`` (as given to ``--header``).

    Raises:
        UsageError: no colon, an invalid header name, or a line break in the
            value (header injection).
    """
    name, sep, value = text.partition(":")
    name, value = name.strip(), value.strip()
    if not sep or not name:
        raise UsageError(
            f"invalid --header {text!r}", hint='Use the form --header "Name: value".'
        )
    if not _HEADER_NAME_RE.match(name):
        raise UsageError(f"invalid header name {name!r} in --header")
    if any(ch in value for ch in "\r\n\x00"):
        raise UsageError(f"the value of header {name!r} contains a line break")
    return name, value


# ---------------------------------------------------------------------- options


@dataclass
class ScanOptions:
    """Raw ``scan`` command-line values; ``None``/``False`` means "not given"."""

    config: Path | None = None
    target: str | None = None
    spec: str | None = None
    mcp_endpoints: list[str] = field(default_factory=list)
    mcp_lock: Path | None = None
    profiles: list[str] = field(default_factory=list)
    exclude_profiles: list[str] = field(default_factory=list)
    intensity: Intensity | None = None
    formats: list[str] = field(default_factory=list)
    output: Path | None = None
    fail_on: FailOn | None = None
    accepted: Path | None = None
    min_confidence: MinConfidence | None = None
    allow_destructive: bool = False
    dry_run: bool = False
    max_requests: int | None = None
    rate_limit: float | None = None
    concurrency: int | None = None
    proxy: str | None = None
    insecure: bool = False
    headers: list[str] = field(default_factory=list)
    token: str | None = None
    goal: str | None = None
    llm_provider: LLMProviderChoice | None = None
    no_llm: bool = False
    fuzz: bool = False
    fuzz_level: int | None = None
    stateful: bool = False
    race: bool = False
    interactive: bool = False
    demo: bool = False
    include_endpoints: list[str] = field(default_factory=list)


def _set(tree: dict[str, Any], section: str, key: str, value: Any) -> None:
    if value is None:
        return
    tree.setdefault(section, {})[key] = value


def normalize_formats(formats: Sequence[str]) -> list[str]:
    """Validate report format names (aliases like ``md`` allowed), deduplicated."""
    from chaos_kitten.reporting import normalize_format

    out: list[str] = []
    for item in formats:
        for part in str(item).split(","):
            if part.strip():
                kind = normalize_format(part)
                if kind not in out:
                    out.append(kind)
    return out


def build_overrides(opts: ScanOptions) -> dict[str, Any]:
    """The config mapping the flags describe (only what was given)."""
    tree: dict[str, Any] = {}
    _set(tree, "target", "base_url", opts.target)
    _set(tree, "target", "spec", opts.spec)
    if opts.mcp_endpoints:
        tree.setdefault("target", {})["mcp_endpoints"] = list(opts.mcp_endpoints)
    if opts.mcp_lock is not None:
        _set(tree, "target", "mcp_lock", str(opts.mcp_lock))
    if opts.headers:
        tree.setdefault("target", {})["headers"] = dict(
            parse_header(h) for h in opts.headers
        )

    _set(tree, "executor", "rate_limit", opts.rate_limit)
    if opts.concurrency is not None:
        _set(tree, "executor", "max_concurrency", opts.concurrency)
        _set(tree, "executor", "per_host_concurrency", opts.concurrency)
    _set(tree, "executor", "proxy", opts.proxy)
    if opts.insecure:
        _set(tree, "executor", "verify_tls", False)

    if opts.allow_destructive:
        _set(tree, "safety", "destructive_mode", True)
    if opts.dry_run:
        _set(tree, "safety", "dry_run", True)
    _set(tree, "safety", "max_requests", opts.max_requests)

    if opts.profiles:
        _set(tree, "scan", "profiles", list(opts.profiles))
    if opts.exclude_profiles:
        _set(tree, "scan", "exclude_profiles", list(opts.exclude_profiles))
    if opts.include_endpoints:
        _set(tree, "scan", "include_endpoints", list(opts.include_endpoints))
    _set(tree, "scan", "intensity", opts.intensity.value if opts.intensity else None)
    _set(tree, "scan", "goal", opts.goal)
    for flag in ("fuzz", "stateful", "race", "interactive"):
        if getattr(opts, flag):
            _set(tree, "scan", flag, True)
    _set(tree, "scan", "fuzz_level", opts.fuzz_level)

    if opts.no_llm:
        _set(tree, "llm", "provider", "none")
    elif opts.llm_provider is not None:
        _set(tree, "llm", "provider", opts.llm_provider.value)

    if opts.formats:
        _set(tree, "reporting", "formats", normalize_formats(opts.formats))
    if opts.output is not None:
        _set(tree, "reporting", "output_dir", str(opts.output))
    if opts.fail_on is not None and opts.fail_on is not FailOn.none:
        _set(tree, "reporting", "fail_on", opts.fail_on.value)
    if opts.accepted is not None:
        _set(tree, "reporting", "accepted", str(opts.accepted))
    _set(
        tree,
        "reporting",
        "min_confidence",
        opts.min_confidence.value if opts.min_confidence else None,
    )
    return tree


def _apply_replacements(raw: dict[str, Any], opts: ScanOptions) -> None:
    """Flags that replace (not merge into) the configuration."""
    if opts.fail_on is FailOn.none:  # explicit "none" beats a config threshold
        raw.setdefault("reporting", {})["fail_on"] = None
    if opts.token is not None:
        if not opts.token.strip():
            raise UsageError(
                "--token is empty", hint="Check the variable you pass to --token."
            )
        auth = raw.get("auth") if isinstance(raw.get("auth"), dict) else {}
        identities = (
            dict(auth.get("identities") or {}) if isinstance(auth, dict) else {}
        )
        identities["default"] = {"type": "bearer", "token": opts.token}
        raw["auth"] = {**(auth or {}), "identities": identities}


def _validate(raw: dict[str, Any]) -> ChaosKittenConfig:
    target = raw.get("target")
    if not isinstance(target, dict) or not target.get("base_url"):
        raise ConfigError(
            "No target configured.",
            hint="Pass --target URL, set target.base_url in chaos-kitten.yaml "
            "(create one with 'chaos-kitten init'), or try 'chaos-kitten scan --demo'.",
        )
    try:
        return ChaosKittenConfig.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(format_validation_error(exc)) from exc


def config_file_for(opts: ScanOptions) -> Path | None:
    """The config file a scan reads: ``--config``/``$CHAOS_KITTEN_CONFIG``, else ``./chaos-kitten.yaml`` if present."""
    if opts.config is not None:
        return opts.config
    default = Path(DEFAULT_CONFIG_FILE)
    return default if default.is_file() else None


def resolve_scan_config(
    opts: ScanOptions, *, notes: list[str] | None = None
) -> ChaosKittenConfig:
    """Merge defaults, the config file (or the demo config), env and flags; validate.

    ``notes`` receives migration notes for legacy config keys and the names
    of unset ``${VARIABLES}`` referenced by the file.

    Raises:
        ConfigError / UsageError / ReportError: invalid input (exit code 2).
    """
    notes = notes if notes is not None else []
    overrides = build_overrides(opts)
    if opts.demo:
        return _demo_config(opts, overrides)

    raw: dict[str, Any] = {}
    path = config_file_for(opts)
    if path is not None:
        missing: list[str] = []
        expanded = expand_env(load_config_dict(path), missing=missing)
        raw, migration = migrate_legacy(expanded)
        notes.extend(migration)
        notes.extend(
            f"environment variable ${{{name}}} is not set (referenced in {path})"
            for name in sorted(set(missing))
        )
    raw = deep_merge(raw, overrides)  # CLI values are never ${VAR}-expanded
    _apply_replacements(raw, opts)
    return _validate(raw)


def _demo_config(opts: ScanOptions, overrides: dict[str, Any]) -> ChaosKittenConfig:
    from chaos_kitten.demo import DEMO_BASE_URL, demo_config, is_loopback_url

    if opts.config is not None:
        raise UsageError(
            "--demo cannot be combined with --config",
            hint="--demo uses the bundled lab configuration; the lab's own file is "
            "examples/demo_api/chaos-kitten.demo.yaml.",
        )
    base_url = opts.target or DEMO_BASE_URL
    if not is_loopback_url(base_url):
        raise UsageError(
            f"--demo only scans the local lab, not {mask_url_credentials(base_url)!r}",
            hint="Drop --demo to scan another target (check $CHAOS_KITTEN_TARGET too).",
        )
    target = dict(overrides.get("target") or {})
    target.pop("base_url", None)  # passed to demo_config() as base_url
    if target:
        overrides["target"] = target
    else:
        overrides.pop("target", None)
    if opts.token is not None:  # same semantics as _apply_replacements
        if not opts.token.strip():
            raise UsageError("--token is empty")
        overrides.setdefault("auth", {})["identities"] = {
            "default": {"type": "bearer", "token": opts.token}
        }
    try:
        # The demo config has no fail_on, so "--fail-on none" needs no replacement.
        return demo_config(base_url, **overrides)
    except ValidationError as exc:
        raise ConfigError(format_validation_error(exc)) from exc


# -------------------------------------------------------------------- preflight


def is_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def local_spec_path(config: ChaosKittenConfig) -> Path | None:
    """``target.spec`` as a local path (``None`` for URLs or no spec)."""
    spec = config.target.spec
    if not spec or is_url(spec):
        return None
    return Path(spec).expanduser()


def module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def preflight(config: ChaosKittenConfig) -> None:
    """Offline checks that would otherwise fail mid-scan.

    * local spec, Postman environment, CA bundle and profile directories exist;
    * the file with accepted findings is valid;
    * the report formats are renderable (``pdf`` needs the ``pdf`` extra);
    * the MCP lock file is one;
    * TOTP login flows have ``pyotp`` (the ``mfa`` extra).

    Raises:
        SpecError / ConfigError / ProfileError / DependencyError: exit code 2.
    """
    spec = local_spec_path(config)
    if spec is not None and not spec.is_file():
        raise SpecError(
            f"API spec not found: {config.target.spec}",
            hint="Check --spec / target.spec (relative paths resolve against the "
            "current directory).",
        )
    env_file = config.target.postman_environment
    if env_file and not is_url(env_file) and not Path(env_file).expanduser().is_file():
        raise SpecError(f"Postman environment file not found: {env_file}")
    if config.target.mcp_lock:
        from chaos_kitten.ingest.mcp_lock import load_lock

        load_lock(config.target.mcp_lock)
    if config.reporting.accepted:
        from chaos_kitten.accepted import load_accepted

        load_accepted(config.reporting.accepted)
    bundle = config.executor.ca_bundle
    if bundle and not Path(bundle).expanduser().is_file():
        raise ConfigError(
            f"CA bundle not found: {bundle}", hint="Check executor.ca_bundle."
        )
    for directory in config.scan.profile_dirs:
        if not Path(directory).expanduser().is_dir():
            raise ProfileError(
                f"profile directory not found: {directory}",
                hint="Check scan.profile_dirs.",
            )
    if "pdf" in config.reporting.formats:
        from chaos_kitten.reporting import pdf_available

        if not pdf_available():
            raise DependencyError("PDF reports", "pdf")
    if any(
        ident.totp_secret is not None for ident in config.auth.identities.values()
    ) and not module_available("pyotp"):
        raise DependencyError("TOTP codes for login flows", "mfa")


def prepare_output_dir(path: str | Path) -> Path:
    """Create the report directory now, so permission problems fail before scanning."""
    out = Path(path).expanduser()
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise ReportError(
            f"cannot create the report directory {str(out)!r}: {exc.strerror or exc}",
            hint="Choose another directory with -o/--output.",
        ) from exc
    if not out.is_dir():
        raise ReportError(f"report path {str(out)!r} is not a directory")
    return out


def config_warnings(config: ChaosKittenConfig) -> list[str]:
    """Risky settings worth a loud warning before the scan starts."""
    out: list[str] = []
    if config.safety.destructive_mode:
        out.append(
            "destructive mode is ON: DELETE requests and data-modifying payloads are "
            "allowed. Never do this against production."
        )
    if not config.executor.verify_tls:
        out.append("TLS certificate verification is OFF (--insecure).")
    if config.safety.max_requests is None:
        out.append("no request budget (safety.max_requests is null).")
    return out


def summarize_sources(opts: ScanOptions) -> str:
    """Short description of where the configuration came from (for -v)."""
    if opts.demo:
        return "bundled demo configuration"
    path = config_file_for(opts)
    return f"config file {path}" if path else "command-line flags only"


__all__ = [
    "FailOn",
    "Intensity",
    "LLMProviderChoice",
    "MinConfidence",
    "ScanOptions",
    "build_overrides",
    "config_file_for",
    "config_warnings",
    "is_url",
    "local_spec_path",
    "module_available",
    "normalize_formats",
    "parse_header",
    "preflight",
    "prepare_output_dir",
    "resolve_scan_config",
    "summarize_sources",
]
