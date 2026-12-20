"""The MCP tools, independent of the MCP SDK (plain async methods returning dicts).

:class:`ChaosKittenTools` implements every tool the server exposes;
:mod:`chaos_kitten.mcp_server.server` only registers thin wrappers with the
SDK. Each result is a JSON-safe ``dict`` that starts with the fixed
``note`` (:data:`~.sanitize.UNTRUSTED_NOTE`) and keeps target-controlled
text under ``untrusted_target_data`` (see :mod:`.views`).

Refused arguments raise :class:`ToolInputError` (the server turns it into a
tool error result). Problems caused by the *content* of a spec or by the
target (a spec that does not parse, a failed scan) are returned as normal
results with the details under ``untrusted_target_data``.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import os
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Final, Literal, get_args
from urllib.parse import urlsplit

import httpx
from pydantic import ValidationError

from chaos_kitten.config.loader import deep_merge, migrate_legacy
from chaos_kitten.config.schema import ChaosKittenConfig, IdentityConfig
from chaos_kitten.engine.paths import is_valid_scan_id
from chaos_kitten.engine.store import RunStore, ScanNotFoundError, StoreError
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.http.safety import is_method_override_name
from chaos_kitten.http.scope import ScopePolicy, origin_of
from chaos_kitten.mcp_server.guard import TargetGuard
from chaos_kitten.mcp_server.sanitize import (
    SHORT_LIMIT,
    TEXT_LIMIT,
    UNTRUSTED_KEY,
    UNTRUSTED_NOTE,
    URL_LIMIT,
    clean_message,
    clean_optional,
    clean_text,
)
from chaos_kitten.mcp_server.scans import ManagedScan, ScanService
from chaos_kitten.mcp_server.settings import MAX_WAIT, McpServerSettings
from chaos_kitten.mcp_server.views import (
    TrustedText,
    diff_view,
    finding_detail,
    finding_row,
    profile_view,
    scan_view,
    severity_counts,
    summary_view,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile, ProfileCategory
from chaos_kitten.models.scan import ScanResult, ScanStatus

logger = logging.getLogger(__name__)

#: ``progress(progress, total, message)`` — MCP progress notifications.
ProgressFn = Callable[[float, "float | None", "str | None"], Awaitable[None]]
#: ``loader(extra_dirs)`` → every attack profile (blocking).
ProfileLoader = Callable[[Sequence[str]], list[AttackProfile]]

Intensity = Literal["low", "medium", "high"]

MAX_SPEC_BYTES: Final = 10 * 1024 * 1024
MAX_CONFIG_BYTES: Final = 1024 * 1024
#: YAML nodes a config may expand to (aliases counted); real configs have < 1,000.
MAX_CONFIG_NODES: Final = 50_000
MAX_IDENTITIES: Final = 4
#: Methods an agent-supplied login request may use.
LOGIN_METHODS: Final = frozenset({"GET", "POST"})
MAX_SELECTORS: Final = 50
MAX_ENDPOINT_PATTERNS: Final = 50
MAX_MCP_ENDPOINTS: Final = 20
MAX_TOP_FINDINGS: Final = 50
MAX_PAGE: Final = 200
#: Seconds between two progress notifications while a tool waits for a scan.
PROGRESS_INTERVAL: Final = 2.0
DASHBOARD_URL: Final = "http://127.0.0.1:8484"

#: File types a spec argument may have (OpenAPI/Swagger, Postman, GraphQL SDL).
SPEC_SUFFIXES: Final = frozenset(
    {".json", ".yaml", ".yml", ".graphql", ".graphqls", ".gql", ".sdl"}
)
#: File types a config argument may have.
CONFIG_SUFFIXES: Final = frozenset({".yaml", ".yml", ".json"})

_IDENTITY_NAME_RE: Final = re.compile(r"[A-Za-z0-9_-]{1,32}")
_ENV_REF_RE: Final = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ToolInputError(ChaosKittenError):
    """A tool argument was refused (returned to the agent as a tool error)."""


def load_all_profiles(extra_dirs: Sequence[str] = ()) -> list[AttackProfile]:
    """Every attack profile, default-enabled or not (blocking)."""
    from chaos_kitten.profiles import load_profiles

    every_category = list(get_args(ProfileCategory))
    return load_profiles(
        extra_dirs=list(extra_dirs), include=every_category, strict=False
    )


def _is_url(value: str) -> bool:
    parts = urlsplit(value)
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


def _origin(url: str) -> str | None:
    """``scheme://host:port`` of an http(s) URL (``None`` if it is not one)."""
    try:
        parsed = httpx.URL(url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.host:
            return None
        return origin_of(parsed)
    except (httpx.InvalidURL, TypeError, ValueError, UnicodeError):
        return None


def _clamp_wait(value: float | None, default: float) -> float:
    if value is None:
        return default
    return min(max(0.0, float(value)), MAX_WAIT)


def _validation_summary(exc: ValidationError, limit: int) -> str:
    """``loc: message`` pairs of a pydantic error (never the rejected input values)."""
    problems = "; ".join(
        f"{'.'.join(str(p) for p in e['loc']) or '(root)'}: {e['msg']}"
        for e in exc.errors()[:limit]
    )
    return clean_message(problems, 600)


def _with_hint(exc: ChaosKittenError) -> str:
    message = exc.message or type(exc).__name__
    return f"{message} ({exc.hint})" if exc.hint else message


class ChaosKittenTools:
    """The tool implementations behind the MCP server.

    Args:
        settings: the human's limits (see :class:`McpServerSettings`).
        guard: target guard (default: built from ``settings``).
        service: scan service (default: built from ``settings`` and ``guard``).
        store: run store for the default service.
        profile_loader: replaces :func:`load_all_profiles` (tests).

    Raises:
        ConfigError: invalid settings (bad ``--allow-target``, workspace).
    """

    def __init__(
        self,
        settings: McpServerSettings,
        *,
        guard: TargetGuard | None = None,
        service: ScanService | None = None,
        store: RunStore | None = None,
        profile_loader: ProfileLoader | None = None,
    ) -> None:
        self.settings = settings
        self.workspace = settings.resolved_workspace()
        self.guard = guard if guard is not None else settings.make_guard()
        self.service = (
            service
            if service is not None
            else ScanService(settings, self.guard, store=store)
        )
        self.store = self.service.store
        self._profile_loader = profile_loader or load_all_profiles
        self._profiles: list[AttackProfile] | None = None
        self._profiles_lock = asyncio.Lock()
        self._trusted: TrustedText | None = None

    # ------------------------------------------------------------- helpers

    @staticmethod
    def _result(**content: Any) -> dict[str, Any]:
        return {"note": UNTRUSTED_NOTE, **content}

    def _workspace_file_sync(
        self, value: str, *, what: str, max_bytes: int, suffixes: frozenset[str]
    ) -> Path:
        text = value.strip()
        if not text or len(text) > 4096 or "\x00" in text:
            raise ToolInputError(f"invalid {what} path")
        candidate = Path(text).expanduser()
        if not candidate.is_absolute():
            candidate = self.workspace / candidate
        try:
            # Not strict: whether a file outside the workspace exists is not
            # revealed (containment is checked before existence).
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ToolInputError(f"invalid {what} path") from exc
        if not resolved.is_relative_to(self.workspace):
            raise ToolInputError(
                f"the {what} file must be inside the workspace {self.workspace}",
                hint="The person running the server can start it in another directory "
                "or pass --workspace.",
            )
        # Hidden files and directories (.env, .git, .ssh, ...) are never read,
        # and only spec/config file types are: tool results quote parser errors.
        if any(
            part.startswith(".") for part in resolved.relative_to(self.workspace).parts
        ):
            raise ToolInputError(
                f"the {what} file is in a hidden file or directory; it is not read"
            )
        if resolved.suffix.lower() not in suffixes:
            raise ToolInputError(
                f"the {what} file must have one of these extensions: "
                + ", ".join(sorted(suffixes))
            )
        if not resolved.is_file():
            raise ToolInputError(
                f"{what} file not found: {clean_text(text, URL_LIMIT)}",
                hint=f"Relative paths are resolved against the workspace {self.workspace}.",
            )
        if resolved.stat().st_size > max_bytes:
            raise ToolInputError(f"the {what} file is larger than {max_bytes} bytes")
        return resolved

    async def workspace_file(
        self,
        value: str,
        *,
        what: str,
        max_bytes: int,
        suffixes: frozenset[str] = SPEC_SUFFIXES,
    ) -> Path:
        """Resolve a file argument.

        It must be an existing regular file inside the workspace, outside any
        hidden directory, with one of ``suffixes`` and at most ``max_bytes``.

        Raises:
            ToolInputError: the path is refused.
        """
        return await asyncio.to_thread(
            self._workspace_file_sync,
            value,
            what=what,
            max_bytes=max_bytes,
            suffixes=suffixes,
        )

    def _relative(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.workspace))
        except ValueError:  # pragma: no cover - workspace files are inside it
            return str(path)

    async def profiles(self) -> list[AttackProfile]:
        """Every available profile (loaded once, in a worker thread)."""
        async with self._profiles_lock:
            if self._profiles is None:
                dirs = self.settings.scan_defaults.get("scan", {}).get(
                    "profile_dirs", []
                )
                loaded = await asyncio.to_thread(self._profile_loader, list(dirs or []))
                self._profiles = sorted(loaded, key=lambda p: p.id)
        return self._profiles

    async def trusted_text(self) -> TrustedText:
        """Remediation texts and references written by the available profiles."""
        if self._trusted is None:
            self._trusted = TrustedText.from_profiles(await self.profiles())
        return self._trusted

    async def _check_selectors(self, selectors: Sequence[str], what: str) -> list[str]:
        cleaned = [s.strip() for s in selectors if s and s.strip()]
        if len(cleaned) > MAX_SELECTORS:
            raise ToolInputError(f"too many {what} (at most {MAX_SELECTORS})")
        if not cleaned:
            return []
        profiles = await self.profiles()
        unknown = [
            s for s in cleaned if not any(p.matches_selector(s) for p in profiles)
        ]
        if unknown:
            categories = sorted({p.category for p in profiles})
            raise ToolInputError(
                f"unknown {what}: {', '.join(clean_text(u, 64) for u in unknown[:10])}",
                hint="Use profile ids, checks, categories or tags from list_profiles "
                f"(categories: {', '.join(categories)}).",
            )
        return cleaned

    async def _load_result(self, scan_id: str) -> ScanResult:
        if not is_valid_scan_id(scan_id):
            raise ToolInputError("invalid scan id", hint="Use an id from list_scans.")
        try:
            return await asyncio.to_thread(self.store.load_result, scan_id)
        except ScanNotFoundError as exc:
            raise ToolInputError(
                f"no scan with id {clean_text(scan_id, 128)}",
                hint="Use an id from list_scans.",
            ) from exc
        except StoreError as exc:
            raise ToolInputError(
                f"scan {clean_text(scan_id, 128)} cannot be read: "
                f"{clean_message(exc.message)}"
            ) from exc

    async def _findings(self, scan_id: str) -> tuple[ScanResult | None, list[Finding]]:
        """The scan's findings: the final list, or those found so far while it runs here."""
        managed = self.service.get(scan_id)
        if managed is not None and not managed.finished:
            found = await asyncio.to_thread(self.store.load_findings, scan_id)
            return None, found
        result = await self._load_result(scan_id)
        return result, list(result.findings)

    # ----------------------------------------------------------- scan_api

    async def _check_spec(self, spec: str, target: str) -> str:
        spec = spec.strip()
        if _is_url(spec):
            if len(spec) > URL_LIMIT * 4:
                raise ToolInputError("the spec URL is too long")
            decision = ScopePolicy(target, ()).check(spec)
            if not decision.allowed:
                raise ToolInputError(
                    f"the spec URL must be on the target host ({decision.reason})",
                    hint="Pass the path of a spec file in the workspace instead.",
                )
            return spec
        path = await self.workspace_file(spec, what="spec", max_bytes=MAX_SPEC_BYTES)
        return str(path)

    @staticmethod
    def _check_mcp_endpoints(endpoints: Sequence[str], target: str) -> list[str]:
        if len(endpoints) > MAX_MCP_ENDPOINTS:
            raise ToolInputError(
                f"too many MCP endpoints (at most {MAX_MCP_ENDPOINTS})"
            )
        scope = ScopePolicy(target, ())
        out: list[str] = []
        for raw in endpoints:
            value = raw.strip()
            if not value or len(value) > URL_LIMIT:
                raise ToolInputError("invalid MCP endpoint (empty or too long)")
            if _is_url(value):
                decision = scope.check(value)
                if not decision.allowed:
                    raise ToolInputError(
                        f"MCP endpoint outside the target host ({decision.reason})"
                    )
            elif not value.startswith("/"):
                raise ToolInputError(
                    "MCP endpoints must be paths like /mcp or URLs on the target host"
                )
            out.append(value)
        return out

    async def _check_identities(
        self, identities: Mapping[str, Any], *, destructive: bool = False
    ) -> dict[str, IdentityConfig]:
        """Validate the agent's identities.

        Token endpoints must pass the target guard, a login request must be a
        ``GET`` or ``POST``, and outside destructive mode no credential may be
        named like an HTTP method override (``X-HTTP-Method-Override``,
        ``_method``, ...).
        """
        if len(identities) > MAX_IDENTITIES:
            raise ToolInputError(f"too many identities (at most {MAX_IDENTITIES})")
        out: dict[str, IdentityConfig] = {}
        for name, value in identities.items():
            if not isinstance(name, str) or not _IDENTITY_NAME_RE.fullmatch(name):
                raise ToolInputError(
                    "identity names must be 1-32 letters, digits, '-' or '_' "
                    "(e.g. 'default' and 'user_b')"
                )
            if not isinstance(value, Mapping):
                raise ToolInputError(f"identity {name!r} must be an object")
            try:
                identity = IdentityConfig.model_validate(dict(value))
            except ValidationError as exc:
                raise ToolInputError(
                    f"invalid identity {name!r}: {_validation_summary(exc, 5)}"
                ) from exc
            if identity.type == "login" and identity.login is not None:
                method = identity.login.method.strip().upper()
                if method not in LOGIN_METHODS:
                    raise ToolInputError(
                        f"identity {name!r}: login.method must be GET or POST",
                        hint="A login request is sent before the scan starts; "
                        "other methods are refused.",
                    )
            if not destructive:
                for credential in identity.credential_names():
                    if is_method_override_name(credential):
                        raise ToolInputError(
                            f"identity {name!r}: {clean_text(credential, 64)!r} is "
                            "an HTTP method override, not a credential; it is "
                            "refused in safe mode"
                        )
            if identity.token_url and _is_url(identity.token_url):
                decision = await self.guard.check_url(identity.token_url)
                if not decision.allowed:
                    raise ToolInputError(
                        f"identity {name!r}: token_url refused: {decision.reason}"
                    )
            out[name] = identity
        return out

    def _defaults_for(self, target: str) -> tuple[dict[str, Any], str | None]:
        """The ``--config`` defaults for a scan of ``target``, and a note.

        The human's credentials (``auth.identities``, ``target.headers`` and
        the Postman environment, often with secrets from ``${ENV}``) belong
        to the API the config describes. They are kept only when ``target``
        has the origin (scheme, host, port) of the config's
        ``target.base_url``; otherwise they are dropped, so an agent cannot
        send them to a listener of its choice, and the note says so.
        """
        defaults = copy.deepcopy(dict(self.settings.scan_defaults))
        target_section = defaults.get("target")
        if not isinstance(target_section, dict):
            target_section = {}
        auth_section = defaults.get("auth")
        if not isinstance(auth_section, dict):
            auth_section = {}
        dropped = [
            label
            for label, present in (
                ("identities", bool(auth_section.get("identities"))),
                ("headers", bool(target_section.get("headers"))),
                (
                    "Postman environment",
                    bool(target_section.get("postman_environment")),
                ),
            )
            if present
        ]
        if not dropped:
            return defaults, None
        configured = target_section.get("base_url")
        home = _origin(configured) if isinstance(configured, str) else None
        if home is not None and home == _origin(target):
            return defaults, None
        auth_section.pop("identities", None)
        target_section.pop("headers", None)
        target_section.pop("postman_environment", None)
        what = (
            dropped[0]
            if len(dropped) == 1
            else f"{', '.join(dropped[:-1])} and {dropped[-1]}"
        )
        if home is None:
            note = (
                f"Credentials from the server's --config file ({what}) were not "
                "used: the file sets no target.base_url, so they are sent to no "
                "target."
            )
        else:
            note = (
                f"Credentials from the server's --config file ({what}) were not "
                "used for this target: they are only sent to "
                f"{clean_text(home, URL_LIMIT)}."
            )
        logger.info("%s", note)
        return defaults, note

    async def build_scan_config(
        self,
        *,
        target: str,
        spec: str | None = None,
        mcp_endpoints: Sequence[str] | None = None,
        graphql_endpoint: str | None = None,
        profiles: Sequence[str] | None = None,
        exclude_profiles: Sequence[str] | None = None,
        endpoints: Sequence[str] | None = None,
        intensity: Intensity = "medium",
        max_requests: int | None = None,
        identities: Mapping[str, Any] | None = None,
        destructive: bool = False,
        notes: list[str] | None = None,
    ) -> ChaosKittenConfig:
        """Validate the scan arguments against the human's limits and build the config.

        ``notes`` receives what the agent should know about the settings (for
        example that the ``--config`` credentials were not used for this
        target).

        Raises:
            ToolInputError: an argument is refused.
        """
        target = (target or "").strip()
        if not target or len(target) > URL_LIMIT * 4:
            raise ToolInputError(
                "target must be an http(s) URL such as http://127.0.0.1:8000"
            )
        decision = await self.guard.check_url(target)
        if not decision.allowed:
            raise ToolInputError(f"target refused: {decision.reason}")
        if destructive and not self.settings.allow_destructive:
            raise ToolInputError(
                "destructive mode is disabled on this MCP server",
                hint="Only the person running the server can enable it, with "
                "`chaos-kitten mcp --allow-destructive`; scans run in safe mode otherwise.",
            )
        if max_requests is not None and max_requests < 1:
            raise ToolInputError("max_requests must be at least 1")
        budget = (
            self.settings.max_requests
            if max_requests is None
            else min(max_requests, self.settings.max_requests)
        )
        target_section: dict[str, Any] = {"base_url": target}
        if spec:
            target_section["spec"] = await self._check_spec(spec, target)
        if mcp_endpoints:
            target_section["mcp_endpoints"] = self._check_mcp_endpoints(
                mcp_endpoints, target
            )
        if graphql_endpoint:
            value = graphql_endpoint.strip()
            if not value.startswith("/") or len(value) > URL_LIMIT:
                raise ToolInputError("graphql_endpoint must be a path such as /graphql")
            target_section["graphql_endpoint"] = value
        scan_section: dict[str, Any] = {"intensity": intensity, "interactive": False}
        if profiles:
            scan_section["profiles"] = await self._check_selectors(profiles, "profiles")
        if exclude_profiles:
            scan_section["exclude_profiles"] = await self._check_selectors(
                exclude_profiles, "excluded profiles"
            )
        if endpoints:
            patterns = [p.strip() for p in endpoints if p and p.strip()]
            if len(patterns) > MAX_ENDPOINT_PATTERNS or any(
                len(p) > URL_LIMIT for p in patterns
            ):
                raise ToolInputError(
                    f"at most {MAX_ENDPOINT_PATTERNS} endpoint patterns of up to {URL_LIMIT} characters"
                )
            scan_section["include_endpoints"] = patterns
        overrides: dict[str, Any] = {"target": target_section, "scan": scan_section}
        defaults, note = self._defaults_for(target)
        if note is not None and notes is not None:
            notes.append(note)
        raw = deep_merge(defaults, overrides)
        if identities:
            # The agent's identities are added to (and override, by name) those
            # of the human's --config defaults.
            auth = dict(raw.get("auth") or {})
            merged = dict(auth.get("identities") or {})
            merged.update(
                await self._check_identities(identities, destructive=destructive)
            )
            auth["identities"] = merged
            raw["auth"] = auth
        # Human-only limits always win over defaults and arguments.
        safety = dict(raw.get("safety") or {})
        safety.update(
            allowed_domains=[],
            destructive_mode=bool(destructive),
            max_requests=budget,
            max_duration=self.settings.max_duration,
            dry_run=False,
        )
        raw["safety"] = safety
        raw["llm"] = {"provider": "none"}
        executor = dict(raw.get("executor") or {})
        executor.pop("proxy", None)  # a proxy would hide the destination from the guard
        raw["executor"] = executor
        raw["version"] = 1
        try:
            return ChaosKittenConfig.model_validate(raw)
        except ValidationError as exc:
            raise ToolInputError(
                f"invalid scan settings: {_validation_summary(exc, 8)}"
            ) from exc

    async def scan_api(
        self,
        *,
        target: str,
        spec: str | None = None,
        mcp_endpoints: Sequence[str] | None = None,
        graphql_endpoint: str | None = None,
        profiles: Sequence[str] | None = None,
        exclude_profiles: Sequence[str] | None = None,
        endpoints: Sequence[str] | None = None,
        intensity: Intensity = "medium",
        max_requests: int | None = None,
        identities: Mapping[str, Any] | None = None,
        destructive: bool = False,
        name: str | None = None,
        wait_seconds: float | None = None,
        top: int = 10,
        progress: ProgressFn | None = None,
    ) -> dict[str, Any]:
        """Start a scan and wait (up to ``wait_seconds``) for its result."""
        notes: list[str] = []
        config = await self.build_scan_config(
            target=target,
            spec=spec,
            mcp_endpoints=mcp_endpoints,
            graphql_endpoint=graphql_endpoint,
            profiles=profiles,
            exclude_profiles=exclude_profiles,
            endpoints=endpoints,
            intensity=intensity,
            max_requests=max_requests,
            identities=identities,
            destructive=destructive,
            notes=notes,
        )
        display = clean_optional(name, 100)
        try:
            managed = await self.service.start(config, name=display, notes=notes)
        except ChaosKittenError as exc:
            raise ToolInputError(_with_hint(exc)) from exc
        wait = _clamp_wait(wait_seconds, self.settings.default_wait)
        await self._wait(managed, wait, progress)
        return await self._scan_payload(managed.scan_id, managed=managed, top=top)

    async def _wait(
        self, managed: ManagedScan, wait: float, progress: ProgressFn | None
    ) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait
        step = 0
        while not managed.finished:
            remaining = deadline - loop.time()
            if remaining <= 0:
                return
            await self.service.wait(managed, min(remaining, PROGRESS_INTERVAL))
            if progress is not None and not managed.finished:
                step += 1
                try:
                    await progress(float(step), None, managed.progress.message())
                except Exception as exc:  # progress is best effort
                    logger.debug("progress notification failed: %s", exc)

    def _next_steps(self, scan_id: str, *, running: bool, findings: int) -> list[str]:
        if running:
            return [
                f"Call get_scan(scan_id='{scan_id}', wait_seconds=45) until status is no longer 'running'.",
                f"cancel_scan(scan_id='{scan_id}') stops it; findings found so far are kept.",
            ]
        steps = []
        if findings:
            steps.append(
                f"get_finding(scan_id='{scan_id}', finding_id=...) returns evidence, "
                "remediation and a curl PoC; list_findings pages through all findings."
            )
            steps.append(
                "Fix the code, restart the API, then run scan_api again with the same "
                "arguments (narrow it with 'endpoints' and 'profiles') to confirm the fix."
            )
        steps.append(
            f"The human can open it in the dashboard: run `chaos-kitten serve`, then "
            f"{DASHBOARD_URL}/scans/{scan_id}."
        )
        return steps

    def _limits(self, managed: ManagedScan | None) -> dict[str, Any]:
        return {
            "destructive": managed.destructive if managed is not None else None,
            "max_requests": managed.max_requests if managed is not None else None,
            "max_duration_s": self.settings.max_duration,
        }

    async def _scan_payload(
        self, scan_id: str, *, managed: ManagedScan | None, top: int
    ) -> dict[str, Any]:
        top = min(max(0, top), MAX_TOP_FINDINGS)
        if managed is not None and not managed.finished:
            found = await asyncio.to_thread(self.store.load_findings, scan_id)
            from chaos_kitten.reporting.summary import sort_findings

            ordered = sort_findings(found)
            elapsed = max(0.0, self.service._clock() - managed.started)
            return self._result(
                scan={
                    "scan_id": scan_id,
                    "status": ScanStatus.RUNNING.value,
                    "target": clean_text(managed.target, URL_LIMIT),
                    "elapsed_s": round(elapsed, 1),
                    "progress": managed.progress.as_dict(),
                    "limits": self._limits(managed),
                    "counts_so_far": severity_counts(ordered),
                    "findings_so_far": [finding_row(f) for f in ordered[:top]],
                    "notes": list(managed.notes),
                },
                next_steps=self._next_steps(
                    scan_id, running=True, findings=len(ordered)
                ),
            )
        result = managed.result if managed is not None and managed.result else None
        if result is None:
            result = await self._load_result(scan_id)
        view = scan_view(result, top=top)
        if managed is not None:
            view["limits"] = self._limits(managed)
            view["notes"] = list(managed.notes)
            if managed.expired:
                view["stopped_by"] = "time limit"
            elif managed.cancel_requested:
                view["stopped_by"] = "cancel"
            if managed.error:
                view[UNTRUSTED_KEY]["errors"].insert(0, clean_message(managed.error))
        return self._result(
            scan=view,
            next_steps=self._next_steps(
                scan_id,
                running=not result.status.is_terminal,
                findings=view["findings_total"],
            ),
        )

    # ------------------------------------------------------ reading scans

    async def get_scan(
        self,
        scan_id: str,
        *,
        wait_seconds: float = 0.0,
        top: int = 10,
        progress: ProgressFn | None = None,
    ) -> dict[str, Any]:
        """A scan's status and top findings (optionally waiting for it to finish)."""
        if not is_valid_scan_id(scan_id):
            raise ToolInputError("invalid scan id", hint="Use an id from list_scans.")
        managed = self.service.get(scan_id)
        if managed is not None and not managed.finished:
            await self._wait(managed, _clamp_wait(wait_seconds, 0.0), progress)
        return await self._scan_payload(scan_id, managed=managed, top=top)

    async def cancel_scan(self, scan_id: str) -> dict[str, Any]:
        """Stop a scan this server started (findings so far are kept)."""
        if not is_valid_scan_id(scan_id):
            raise ToolInputError("invalid scan id", hint="Use an id from list_scans.")
        managed = self.service.cancel(scan_id)
        if managed is None:
            result = await self._load_result(scan_id)
            if result.status.is_terminal:
                raise ToolInputError(
                    f"scan {scan_id} already finished ({result.status.value})"
                )
            raise ToolInputError(
                f"scan {scan_id} is run by another process (the CLI or the dashboard)",
                hint="Stop it there.",
            )
        await self.service.wait(managed, 10.0)
        return await self._scan_payload(scan_id, managed=managed, top=5)

    async def list_scans(
        self, *, limit: int = 20, status: str | None = None
    ) -> dict[str, Any]:
        """Recent scans from the shared history (newest first)."""
        limit = min(max(1, limit), MAX_PAGE)
        wanted: ScanStatus | None = None
        if status:
            try:
                wanted = ScanStatus(status.strip().lower())
            except ValueError as exc:
                raise ToolInputError(
                    f"unknown status; use one of {', '.join(s.value for s in ScanStatus)}"
                ) from exc
        summaries = await asyncio.to_thread(self.store.list_scans)
        if wanted is not None:
            summaries = [s for s in summaries if s.status is wanted]
        return self._result(
            total=len(summaries),
            scans=[summary_view(s) for s in summaries[:limit]],
            running_here=[m.scan_id for m in self.service.running()],
        )

    async def list_findings(
        self,
        scan_id: str,
        *,
        min_severity: str = "info",
        min_confidence: str = "tentative",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """A page of a scan's findings, most severe first."""
        try:
            floor = Severity.parse(min_severity)
            confidence = Confidence(min_confidence.strip().lower())
        except (ValueError, AttributeError) as exc:
            raise ToolInputError(
                "min_severity must be critical/high/medium/low/info and "
                "min_confidence tentative/firm/certain"
            ) from exc
        from chaos_kitten.reporting.summary import sort_findings

        result, found = await self._findings(scan_id)
        selected = [
            f
            for f in sort_findings(found)
            if f.severity.rank >= floor.rank and f.confidence.rank >= confidence.rank
        ]
        limit = min(max(1, limit), MAX_PAGE)
        offset = max(0, offset)
        page = selected[offset : offset + limit]
        return self._result(
            scan_id=scan_id,
            status=result.status.value
            if result is not None
            else ScanStatus.RUNNING.value,
            total=len(selected),
            offset=offset,
            findings=[finding_row(f) for f in page],
            next_offset=offset + len(page)
            if offset + len(page) < len(selected)
            else None,
        )

    async def get_finding(self, scan_id: str, finding_id: str) -> dict[str, Any]:
        """One finding with evidence excerpts, remediation and a curl PoC."""
        finding_id = (finding_id or "").strip()
        if not finding_id or len(finding_id) > 128:
            raise ToolInputError(
                "invalid finding id", hint="Use an id from list_findings."
            )
        result, found = await self._findings(scan_id)
        for finding in found:
            if finding.id == finding_id:
                base_url = result.target if result is not None else None
                trusted = await self.trusted_text()
                return self._result(
                    scan_id=scan_id,
                    finding=finding_detail(finding, base_url=base_url, trusted=trusted),
                )
        raise ToolInputError(
            f"scan {scan_id} has no finding {clean_text(finding_id, 128)}",
            hint="Use an id from list_findings.",
        )

    # ------------------------------------------------- profiles, diff, config

    async def list_profiles(
        self, *, category: str | None = None, include_disabled: bool = True
    ) -> dict[str, Any]:
        """The attack profiles a scan can select."""
        profiles = await self.profiles()
        if category:
            wanted = category.strip().lower()
            profiles = [p for p in profiles if p.category == wanted]
        if not include_disabled:
            profiles = [p for p in profiles if p.default_enabled]
        return self._result(
            total=len(profiles),
            profiles=[profile_view(p) for p in profiles],
            categories=sorted({p.category for p in await self.profiles()}),
            selection_help="scan_api(profiles=[...]) takes profile ids, checks, categories "
            "or tags; without it every default-enabled profile runs.",
        )

    async def diff_specs(self, old: str, new: str) -> dict[str, Any]:
        """Security-aware diff of two local API specs (sends no request)."""
        from chaos_kitten.ingest import diff_surfaces, load_api_surface

        old_path = await self.workspace_file(
            old, what="old spec", max_bytes=MAX_SPEC_BYTES
        )
        new_path = await self.workspace_file(
            new, what="new spec", max_bytes=MAX_SPEC_BYTES
        )
        surfaces = []
        for label, path in (("old", old_path), ("new", new_path)):
            try:
                surfaces.append(await load_api_surface(str(path)))
            except ChaosKittenError as exc:
                return self._result(
                    ok=False,
                    error=f"could not load the {label} spec",
                    **{UNTRUSTED_KEY: {"detail": clean_message(_with_hint(exc))}},
                )
        diff = await asyncio.to_thread(diff_surfaces, surfaces[0], surfaces[1])
        return self._result(
            ok=True,
            old=self._relative(old_path),
            new=self._relative(new_path),
            diff=diff_view(diff),
            next_steps=[
                "scan_api(..., endpoints=[...]) can scan just the added and changed endpoints."
            ],
        )

    async def validate_config(self, path_or_yaml: str) -> dict[str, Any]:
        """Validate a chaos-kitten.yaml (path in the workspace, or inline YAML).

        Environment variables are never read or expanded: ``${NAME:-default}``
        uses its default, and a value taken from ``${NAME}`` is reported as
        not checked. Only whether each referenced variable is set is reported.
        """
        text = path_or_yaml or ""
        if not text.strip():
            raise ToolInputError("pass a file path or the YAML text")
        inline = "\n" in text or ": " in text or text.lstrip().startswith("{")
        if inline:
            if len(text.encode("utf-8", "replace")) > MAX_CONFIG_BYTES:
                raise ToolInputError("the YAML is larger than 1 MiB")
            source = "inline"
            body = text
        else:
            path = await self.workspace_file(
                text,
                what="config",
                max_bytes=MAX_CONFIG_BYTES,
                suffixes=CONFIG_SUFFIXES,
            )
            source = self._relative(path)
            body = await asyncio.to_thread(
                path.read_text, encoding="utf-8", errors="replace"
            )
        return await asyncio.to_thread(self._validate_config_text, body, source)

    def _validate_config_text(self, body: str, source: str) -> dict[str, Any]:
        try:
            return self._validate_config_doc(body, source)
        except RecursionError:
            return self._result(
                valid=False,
                source=source,
                errors=[
                    {"field": "(root)", "message": "the config is nested too deeply"}
                ],
            )

    def _validate_config_doc(self, body: str, source: str) -> dict[str, Any]:
        from chaos_kitten.ingest.loader import safe_load_document

        try:
            # Hardened loader: size cap before parsing, alias bombs refused.
            data = safe_load_document(
                body,
                max_bytes=MAX_CONFIG_BYTES,
                max_nodes=MAX_CONFIG_NODES,
                source="the config",
            )
        except ChaosKittenError as exc:
            return self._result(
                valid=False,
                source=source,
                errors=[
                    {"field": "(yaml)", "message": clean_message(exc.message, 500)}
                ],
            )
        migrated, notes = migrate_legacy(data)
        env_paths: dict[tuple[str, ...], list[str]] = {}
        names: set[str] = set()
        substituted = _substitute_env(migrated, (), env_paths, names)
        errors: list[dict[str, str]] = []
        unchecked: list[dict[str, str]] = []
        config: ChaosKittenConfig | None = None
        try:
            config = ChaosKittenConfig.model_validate(substituted)
        except ValidationError as exc:
            for item in exc.errors()[:50]:
                loc = tuple(str(p) for p in item.get("loc", ()))
                field = clean_text(".".join(loc) or "(root)", SHORT_LIMIT)
                refs = _env_refs_at(loc, env_paths)
                if refs:
                    unchecked.append(
                        {
                            "field": field,
                            "reason": "set from "
                            + ", ".join(f"${{{n}}}" for n in refs)
                            + " at run time; not checked here",
                        }
                    )
                else:
                    errors.append(
                        {
                            "field": field,
                            "message": clean_message(item.get("msg", ""), 500),
                        }
                    )
        out = self._result(
            valid=not errors,
            source=source,
            errors=errors,
            unchecked=unchecked,
            notes=[clean_message(n, 300) for n in notes],
            env_vars=[{"name": n, "set": n in os.environ} for n in sorted(names)],
        )
        if config is not None:
            out["summary"] = self._config_summary(config)
        return out

    def _config_summary(self, config: ChaosKittenConfig) -> dict[str, Any]:
        target = config.target.base_url
        decision = None if "${" in target else self.guard.static_check(target)
        return {
            "target": clean_text(target, URL_LIMIT),
            "spec": clean_optional(config.target.spec, URL_LIMIT),
            "identities": [
                {"name": clean_text(n, 32), "type": i.type}
                for n, i in list(config.auth.identities.items())[:10]
            ],
            "profiles": [clean_text(p, 64) for p in config.scan.profiles[:20]],
            "intensity": config.scan.intensity,
            "destructive_mode": config.safety.destructive_mode,
            "max_requests": config.safety.max_requests,
            "mcp_scan_target": {
                "allowed": decision.allowed if decision is not None else None,
                "reason": clean_text(decision.reason, TEXT_LIMIT)
                if decision is not None
                else "the target comes from an environment variable",
            },
        }


def _env_refs_at(
    loc: tuple[str, ...], env_paths: Mapping[tuple[str, ...], list[str]]
) -> list[str]:
    """Environment variables used at, inside or around the config location ``loc``."""
    refs: list[str] = []
    for path, names in env_paths.items():
        n = min(len(path), len(loc))
        if n and path[:n] == loc[:n]:
            refs.extend(name for name in names if name not in refs)
    return refs


def _substitute_env(
    value: Any,
    path: tuple[str, ...],
    env_paths: dict[tuple[str, ...], list[str]],
    names: set[str],
) -> Any:
    """Replace ``${NAME:-default}`` by its default; record ``${NAME}`` references.

    No environment variable is ever read: values without a default stay as the
    literal ``${NAME}`` text and their location is recorded in ``env_paths``.
    """
    if isinstance(value, str):
        unresolved: list[str] = []

        def sub(match: re.Match[str]) -> str:
            names.add(match.group(1))
            if match.group(2) is not None:
                return match.group(2)
            unresolved.append(match.group(1))
            return match.group(0)

        out = _ENV_REF_RE.sub(sub, value)
        if unresolved:
            env_paths[path] = unresolved
        return out
    if isinstance(value, dict):
        return {
            k: _substitute_env(v, (*path, str(k)), env_paths, names)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [
            _substitute_env(v, (*path, str(i)), env_paths, names)
            for i, v in enumerate(value)
        ]
    return value


__all__ = [
    "ChaosKittenTools",
    "ProgressFn",
    "ToolInputError",
    "load_all_profiles",
]
