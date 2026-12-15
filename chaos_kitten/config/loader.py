"""Load ``chaos-kitten.yaml``: env-var expansion, legacy migration, validation."""

from __future__ import annotations

import copy
import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import ConfigError

DEFAULT_CONFIG_FILE = "chaos-kitten.yaml"
_ENV_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_MAX_CONFIG_BYTES = 1024 * 1024


def expand_env(value: Any, *, missing: list[str] | None = None) -> Any:
    """Recursively replace ``${VAR}`` / ``${VAR:-default}`` in strings.

    Unset variables without a default expand to ``""`` and are reported via
    ``missing`` so the caller can warn (a missing API token should be loud).
    """
    if isinstance(value, str):

        def _sub(m: re.Match[str]) -> str:
            name, default = m.group(1), m.group(2)
            env = os.environ.get(name)
            if env is not None:
                return env
            if default is not None:
                return default
            if missing is not None:
                missing.append(name)
            return ""

        return _ENV_PATTERN.sub(_sub, value)
    if isinstance(value, dict):
        return {k: expand_env(v, missing=missing) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v, missing=missing) for v in value]
    return value


def migrate_legacy(raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Translate pre-1.0 config layouts to version 1. Returns (config, notes)."""
    cfg = copy.deepcopy(raw)
    notes: list[str] = []

    def note(msg: str) -> None:
        notes.append(msg)

    target = (
        cfg.setdefault("target", {}) if isinstance(cfg.get("target", {}), dict) else {}
    )
    if "openapi_spec" in target:
        target.setdefault("spec", target.pop("openapi_spec"))
        note("target.openapi_spec is deprecated; use target.spec")
    if "type" in target and target.get("type") in ("rest", "graphql", "openapi"):
        if target.pop("type") == "graphql":
            target.setdefault("spec_format", "graphql")
        note("target.type is deprecated; use target.spec_format")
    for legacy_key in ("graphql_schema",):
        if legacy_key in target:
            target.setdefault("spec", target.pop(legacy_key))
            target.setdefault("spec_format", "graphql")
            note(f"target.{legacy_key} is deprecated; use target.spec")

    # auth: legacy single-identity shorthand, either under target.auth or top-level auth
    legacy_auth = target.pop("auth", None)
    auth = cfg.get("auth")
    if legacy_auth is not None:
        note("target.auth is deprecated; use auth.identities.default")
        if not auth:
            auth = legacy_auth
    if isinstance(auth, dict) and "identities" not in auth:
        ident = dict(auth)
        ident_type = str(ident.get("type", "none")).lower()
        if ident_type in ("oauth", "oauth2"):
            ident_type = "oauth2_client_credentials"
        if ident_type in ("apikey", "api-key"):
            ident_type = "api_key"
        ident["type"] = ident_type
        for empty in ("totp_secret", "totp_endpoint", "totp_field"):
            if ident.get(empty) in ("", None):
                ident.pop(empty, None)
        if "totp_endpoint" in ident or "totp_field" in ident:
            ident.pop("totp_endpoint", None)
            ident.pop("totp_field", None)
            note("auth.totp_endpoint/totp_field moved to auth.identities.<name>.login")
        if ident_type == "bearer" and not ident.get("token"):
            ident, ident_type = {"type": "none"}, "none"
            note("auth.type is 'bearer' but no token is set; scanning unauthenticated")
        cfg["auth"] = {"identities": {"default": ident}} if ident_type != "none" else {}
        if ident_type != "none":
            note("single-identity auth is deprecated; use auth.identities.default")
    elif auth is None:
        cfg.pop("auth", None)

    # agent -> llm
    agent = cfg.pop("agent", None)
    if isinstance(agent, dict):
        llm = cfg.setdefault("llm", {})
        if "llm_provider" in agent:
            llm.setdefault("provider", agent["llm_provider"])
        if "model" in agent:
            llm.setdefault("model", agent["model"])
        if "temperature" in agent:
            llm.setdefault("temperature", agent["temperature"])
        note("agent.* is deprecated; use llm.*")

    executor = cfg.get("executor")
    if isinstance(executor, dict) and "concurrent_requests" in executor:
        executor.setdefault("max_concurrency", executor.pop("concurrent_requests"))
        note("executor.concurrent_requests is deprecated; use executor.max_concurrency")
    if isinstance(executor, dict) and isinstance(executor.get("timeout"), (int, float)):
        t = float(executor["timeout"])
        executor["timeout"] = {"read": t, "total": max(t * 2, t + 5)}

    reporting = cfg.get("reporting")
    if isinstance(reporting, dict):
        if "format" in reporting:
            fmt = reporting.pop("format")
            reporting.setdefault("formats", [fmt] if isinstance(fmt, str) else fmt)
            note("reporting.format is deprecated; use reporting.formats")
        if "output_path" in reporting:
            reporting.setdefault("output_dir", reporting.pop("output_path"))
            note("reporting.output_path is deprecated; use reporting.output_dir")
        if "include_remediation" in reporting:
            reporting.pop("include_remediation")

    toys = cfg.pop("toys", None)
    if isinstance(toys, dict):
        scan = cfg.setdefault("scan", {})
        if toys.get("enabled"):
            scan.setdefault("profiles", list(toys["enabled"]))
        if toys.get("disabled"):
            scan.setdefault("exclude_profiles", list(toys["disabled"]))
        note(
            "toys.enabled/disabled is deprecated; use scan.profiles / scan.exclude_profiles"
        )

    state_machine = cfg.pop("state_machine", None)
    if isinstance(state_machine, dict):
        cfg.setdefault("scan", {}).setdefault(
            "stateful", bool(state_machine.get("enabled"))
        )
        note("state_machine.enabled is deprecated; use scan.stateful")

    for dropped in ("recon", "adaptive", "execution", "spider", "chaos", "silent"):
        if dropped in cfg:
            value = cfg.pop(dropped)
            if (
                dropped == "execution"
                and isinstance(value, dict)
                and value.get("interactive")
            ):
                cfg.setdefault("scan", {}).setdefault("interactive", True)
            note(f"'{dropped}' section is no longer supported and was ignored")

    cfg.setdefault("version", 1)
    return cfg, notes


def load_config_dict(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"Config file not found: {p}")
    if p.stat().st_size > _MAX_CONFIG_BYTES:
        raise ConfigError(f"Config file is too large: {p}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {p}: {exc}") from exc
    if data is None:
        raise ConfigError(f"Config file is empty: {p}")
    if not isinstance(data, dict):
        raise ConfigError(f"Config root must be a mapping, got {type(data).__name__}")
    return data


def build_config(
    raw: dict[str, Any], *, notes: list[str] | None = None
) -> ChaosKittenConfig:
    """Migrate, expand env vars and validate an in-memory config mapping."""
    missing: list[str] = []
    expanded, migration_notes = migrate_legacy(expand_env(raw, missing=missing))
    if notes is not None:
        notes.extend(migration_notes)
        notes.extend(
            f"environment variable ${{{m}}} is not set" for m in sorted(set(missing))
        )
    try:
        return ChaosKittenConfig.model_validate(expanded)
    except ValidationError as exc:
        raise ConfigError(format_validation_error(exc)) from exc


def load_config(
    path: str | Path | None = None,
    *,
    overrides: dict[str, Any] | None = None,
    notes: list[str] | None = None,
) -> ChaosKittenConfig:
    """Load config from ``path`` (if it exists) and deep-merge ``overrides``.

    ``path=None`` means: use ``$CHAOS_KITTEN_CONFIG`` or ``./chaos-kitten.yaml``
    if present, otherwise start from an empty config (CLI flags must then
    provide at least ``target.base_url``).
    """
    raw: dict[str, Any] = {}
    if path is None:
        candidate = Path(os.environ.get("CHAOS_KITTEN_CONFIG", DEFAULT_CONFIG_FILE))
        if candidate.is_file():
            raw = load_config_dict(candidate)
    else:
        raw = load_config_dict(path)
    if overrides:
        raw = deep_merge(raw, overrides)
    if not isinstance(raw.get("target"), dict) or not raw["target"].get("base_url"):
        raise ConfigError(
            "No target configured. Pass --target URL or set target.base_url in chaos-kitten.yaml "
            "(run 'chaos-kitten init' to create one)."
        )
    return build_config(raw, notes=notes)


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if v is None:
            continue
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def format_validation_error(exc: ValidationError) -> str:
    lines = ["Invalid configuration:"]
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        lines.append(f"  - {loc or '(root)'}: {err.get('msg')}")
    return "\n".join(lines)
