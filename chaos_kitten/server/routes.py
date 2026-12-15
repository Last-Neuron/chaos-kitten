"""The ``/api/v1`` routes (PLAN.md "Server REST API contract").

Handlers stay thin: blocking work (run-store reads, report rendering, profile
loading, spec parsing) runs in worker threads, and domain errors become the
standard error envelope (:mod:`chaos_kitten.server.errors`).
"""

from __future__ import annotations

import asyncio
import importlib.util
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import Response, StreamingResponse

from chaos_kitten._version import __version__
from chaos_kitten.engine.store import ScanNotFoundError, ScanSummary, redact_config
from chaos_kitten.exceptions import (
    AuthError,
    ChaosKittenError,
    DependencyError,
    ReportError,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.reporting.summary import filter_findings, sort_findings
from chaos_kitten.server.catalog import ProfileCatalog
from chaos_kitten.server.errors import (
    ApiError,
    from_chaos_error,
    not_found,
    validation_error,
)
from chaos_kitten.server.manager import ScanManager, ServerRunStore
from chaos_kitten.server.mcp_targets import (
    McpPreview,
    configured_mcp_endpoints,
    label_result,
)
from chaos_kitten.server.reports import (
    content_disposition,
    get_report,
    parse_format,
    report_csp,
)
from chaos_kitten.server.schemas import (
    ExtrasInfo,
    HealthResponse,
    LLMInfo,
    ProfileSummary,
    ScanDetail,
    ScanPage,
    ScanRequest,
    ServerInfo,
    SpecPreview,
    SpecPreviewRequest,
    check_http_url,
)
from chaos_kitten.server.settings import ServerSettings
from chaos_kitten.server.specs import SpecFetcher, preview_spec, spec_error_message
from chaos_kitten.server.sse import (
    STREAM_HEADERS,
    live_stream,
    parse_last_event_id,
    stored_snapshot,
    stored_stream,
)

API_PREFIX: Final = "/api/v1"
#: Configuration sections exposed by ``GET /config/defaults``.
DEFAULT_SECTIONS: Final = ("scan", "safety", "executor", "llm")
#: Optional extras reported by ``GET /info`` (extra name → importable module).
EXTRA_MODULES: Final = {"pdf": "weasyprint", "mfa": "pyotp", "browser": "playwright"}


@dataclass
class ServerState:
    """Everything the routes share (stored on ``app.state.chaos_kitten``)."""

    settings: ServerSettings
    store: ServerRunStore
    manager: ScanManager
    catalog: ProfileCatalog
    fetcher: SpecFetcher
    stored_poll_interval: float = 1.0


def get_state(request: Request) -> ServerState:
    state: ServerState = request.app.state.chaos_kitten
    return state


State = Annotated[ServerState, Depends(get_state)]

router = APIRouter(prefix=API_PREFIX)


def _json(
    model: Any, status_code: int = 200, headers: dict[str, str] | None = None
) -> Response:
    """Serialise a pydantic model (or a list of them) without FastAPI re-validation."""
    if isinstance(model, list):
        body = "[" + ",".join(item.model_dump_json() for item in model) + "]"
    else:
        body = model.model_dump_json()
    return Response(
        content=body.encode("utf-8"),
        status_code=status_code,
        media_type="application/json",
        headers=headers,
    )


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _split(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


# ------------------------------------------------------------------- server


@router.get("/health", response_model=HealthResponse, tags=["server"])
async def health() -> HealthResponse:
    """Liveness probe (public, even when the server requires a token)."""
    return HealthResponse(version=__version__)


@router.get("/info", response_model=ServerInfo, tags=["server"])
async def info(state: State) -> ServerInfo:
    """Version, data directory, auth mode, LLM availability, optional extras, profile count."""
    from chaos_kitten.llm import describe_llm_status

    status = await asyncio.to_thread(
        describe_llm_status, state.manager.default_config.llm
    )
    try:
        profiles = len(await state.catalog.all())
    except ChaosKittenError:
        profiles = 0
    return ServerInfo(
        version=__version__,
        data_dir=str(state.store.root),
        auth_required=state.settings.auth_required,
        llm=LLMInfo(**status),
        extras=ExtrasInfo(
            **{
                name: _module_available(module)
                for name, module in EXTRA_MODULES.items()
            }
        ),
        profiles=profiles,
    )


@router.get("/config/defaults", tags=["server"])
async def config_defaults(state: State) -> dict[str, Any]:
    """Default ``scan``/``safety``/``executor``/``llm`` sections (secrets redacted)."""
    redacted = redact_config(state.manager.default_config)
    return {section: redacted[section] for section in DEFAULT_SECTIONS}


# -------------------------------------------------------------------- scans


def _parse_statuses(value: str | None) -> set[ScanStatus]:
    out: set[ScanStatus] = set()
    for part in _split(value):
        try:
            out.add(ScanStatus(part.lower()))
        except ValueError as exc:
            choices = ", ".join(s.value for s in ScanStatus)
            raise validation_error(
                f"unknown scan status {part!r} (choose from {choices})",
                loc=("query", "status"),
            ) from exc
    return out


def _summary_matches(summary: ScanSummary, needle: str) -> bool:
    hay = " ".join(
        str(v)
        for v in (
            summary.id,
            summary.name,
            summary.target,
            summary.api_title,
            summary.spec_source,
        )
        if v
    ).lower()
    return needle in hay


@router.get("/scans", response_model=ScanPage, tags=["scans"])
async def list_scans(
    state: State,
    status: Annotated[
        str | None, Query(description="Status, or comma-separated statuses.")
    ] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Response:
    """Stored scans, newest first, optionally filtered by status and a search text."""
    statuses = _parse_statuses(status)
    summaries = await asyncio.to_thread(state.store.list_scans)
    needle = (q or "").strip().lower()
    items = [
        s
        for s in summaries
        if (not statuses or s.status in statuses)
        and (not needle or _summary_matches(s, needle))
    ]
    page = ScanPage(items=items[offset : offset + limit], total=len(items))
    return _json(page)


@router.post("/scans", status_code=202, response_model=ScanSummary, tags=["scans"])
async def create_scan(body: ScanRequest, state: State) -> Response:
    """Validate and queue a scan; it starts as soon as a slot is free."""
    await _check_profile_selectors(state.catalog, body)
    summary = await state.manager.submit(body)
    return _json(summary, 202, headers={"Location": f"{API_PREFIX}/scans/{summary.id}"})


async def _check_profile_selectors(catalog: ProfileCatalog, body: ScanRequest) -> None:
    fields: list[tuple[tuple[str, ...], Iterable[str] | None]] = [
        (("body", "profiles"), body.profiles),
        (("body", "exclude_profiles"), body.exclude_profiles),
        (("body", "scan", "profiles"), body.scan.profiles if body.scan else None),
        (
            ("body", "scan", "exclude_profiles"),
            body.scan.exclude_profiles if body.scan else None,
        ),
    ]
    if not any(values for _, values in fields):
        return
    try:
        details: list[dict[str, Any]] = []
        for loc, values in fields:
            unknown = await catalog.unknown_selectors(list(values or ()))
            if unknown:
                details.append(
                    {
                        "loc": list(loc),
                        "msg": "unknown profile id, category or tag: "
                        + ", ".join(unknown),
                        "type": "value_error",
                    }
                )
    except ChaosKittenError as exc:  # the profile library itself is broken
        raise from_chaos_error(exc, status=500) from exc
    if details:
        raise validation_error(str(details[0]["msg"]), details=details)


async def _load_result(state: ServerState, scan_id: str) -> ScanResult:
    """The stored result; a running scan's findings come from its incremental log."""
    try:
        result = await asyncio.to_thread(state.store.load_result, scan_id)
    except ScanNotFoundError as exc:
        raise not_found(f"No scan with id {scan_id!r}.") from exc
    if result.status.is_terminal:
        return result
    return await asyncio.to_thread(_with_live_findings, state.store, result)


def _with_live_findings(store: ServerRunStore, result: ScanResult) -> ScanResult:
    logged = store.load_findings(result.id)
    if not logged:
        return result
    by_id: dict[str, Finding] = {f.id: f for f in logged}
    by_id.update({f.id: f for f in result.findings})  # checkpointed versions carry PoCs
    config = store.load_config(result.id) or {}
    reporting = config.get("reporting") if isinstance(config, dict) else None
    min_confidence = (
        reporting.get("min_confidence") if isinstance(reporting, dict) else None
    )
    if min_confidence not in {c.value for c in Confidence}:
        min_confidence = None
    findings = sort_findings(filter_findings(by_id.values(), min_confidence))
    stats = result.stats.model_copy(deep=True)
    stats.findings = len(findings)
    stats.by_severity = {s.value: 0 for s in Severity}
    for finding in findings:
        stats.by_severity[finding.severity.value] += 1
    return result.model_copy(update={"findings": findings, "stats": stats})


@router.get("/scans/{scan_id}", response_model=ScanDetail, tags=["scans"])
async def get_scan(scan_id: str, state: State) -> Response:
    """The full result, findings and evidence included.

    Coverage entries of MCP endpoints carry ``mcp`` (the server, and the
    tool for ``POST /mcp#tool.<name>`` keys).
    """
    result = await _load_result(state, scan_id)
    config = await asyncio.to_thread(state.store.load_config, scan_id)
    return _json(label_result(result, configured_mcp_endpoints(config)))


@router.delete("/scans/{scan_id}", status_code=204, tags=["scans"])
async def delete_scan(scan_id: str, state: State) -> Response:
    """Cancel the scan if it runs here, then delete everything stored about it."""
    await state.manager.delete(scan_id)
    return Response(status_code=204)


@router.post(
    "/scans/{scan_id}/cancel",
    status_code=202,
    response_model=ScanSummary,
    tags=["scans"],
)
async def cancel_scan(scan_id: str, state: State) -> Response:
    """Ask a queued or running scan to stop (``409`` if it already finished)."""
    summary = await state.manager.cancel(scan_id)
    return _json(summary, 202)


# ----------------------------------------------------------------- findings


def _parse_enum(
    value: str | None, enum: type[Severity] | type[Confidence], name: str
) -> set[str]:
    out: set[str] = set()
    for part in _split(value):
        key = part.lower()
        valid = {member.value for member in enum}
        if key not in valid:
            raise validation_error(
                f"unknown {name} {part!r} (choose from {', '.join(sorted(valid))})",
                loc=("query", name),
            )
        out.add(key)
    return out


def _finding_matches(finding: Finding, needle: str) -> bool:
    hay = " ".join(
        str(v)
        for v in (
            finding.title,
            finding.endpoint,
            finding.rule_id,
            finding.parameter,
            finding.category,
            finding.description,
            finding.profile_id,
            *finding.cwe,
            *finding.owasp,
        )
        if v
    ).lower()
    return needle in hay


@router.get("/scans/{scan_id}/findings", tags=["findings"])
async def list_findings(
    scan_id: str,
    state: State,
    severity: Annotated[
        str | None, Query(description="Severity, or comma-separated severities.")
    ] = None,
    confidence: Annotated[str | None, Query()] = None,
    category: Annotated[str | None, Query()] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> Response:
    """The scan's findings, filtered (``{"items": [Finding], "total": int}``)."""
    severities = _parse_enum(severity, Severity, "severity")
    confidences = _parse_enum(confidence, Confidence, "confidence")
    categories = {c.lower() for c in _split(category)}
    needle = (q or "").strip().lower()
    result = await _load_result(state, scan_id)
    items = [
        f
        for f in result.findings
        if (not severities or f.severity.value in severities)
        and (not confidences or f.confidence.value in confidences)
        and (not categories or f.category.lower() in categories)
        and (not needle or _finding_matches(f, needle))
    ]
    body = (
        '{"items":['
        + ",".join(f.model_dump_json() for f in items)
        + f'],"total":{len(items)}}}'
    )
    return Response(content=body.encode("utf-8"), media_type="application/json")


@router.get(
    "/scans/{scan_id}/findings/{finding_id}", response_model=Finding, tags=["findings"]
)
async def get_finding(scan_id: str, finding_id: str, state: State) -> Response:
    """One finding of a scan."""
    result = await _load_result(state, scan_id)
    for finding in result.findings:
        if finding.id == finding_id:
            return _json(finding)
    raise not_found(f"No finding {finding_id!r} in scan {scan_id}.")


# ------------------------------------------------------------------- events


@router.get("/scans/{scan_id}/events", tags=["scans"], response_class=StreamingResponse)
async def scan_events(
    scan_id: str,
    state: State,
    after: Annotated[
        int | None, Query(ge=0, description="Replay events after this seq.")
    ] = None,
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> Response:
    """Server-Sent Events: history after the cursor, then live events, until ``scan.finished``.

    The cursor is the ``Last-Event-ID`` header (sent on reconnect by
    ``EventSource`` and by the dashboard's ``fetch()`` reader), else
    ``?after=``. Authenticate with ``Authorization: Bearer``; ``?token=`` is
    still accepted on this route for ``EventSource`` clients but deprecated.
    """
    cursor = parse_last_event_id(last_event_id)
    if cursor is None:
        cursor = after or 0
    heartbeat = state.settings.heartbeat_interval
    managed = state.manager.get(scan_id)
    if managed is not None:
        stream = live_stream(
            managed.events, state.store, scan_id, cursor, heartbeat=heartbeat
        )
    else:
        try:
            snapshot = await asyncio.to_thread(
                stored_snapshot, state.store, scan_id, cursor
            )
        except ScanNotFoundError as exc:
            raise not_found(f"No scan with id {scan_id!r}.") from exc
        if snapshot.finished and snapshot.empty:
            # Nothing more will ever come: 204 tells EventSource to stop reconnecting.
            return Response(status_code=204)
        stream = stored_stream(
            state.store,
            scan_id,
            snapshot,
            after=cursor,
            heartbeat=heartbeat,
            poll_interval=state.stored_poll_interval,
        )
    return StreamingResponse(
        stream, media_type="text/event-stream", headers=dict(STREAM_HEADERS)
    )


# ------------------------------------------------------------------ reports


@router.get("/scans/{scan_id}/report", tags=["reports"])
async def scan_report(
    scan_id: str,
    state: State,
    format: Annotated[str, Query(max_length=20)] = "html",  # noqa: A002 - API contract name
    inline: Annotated[
        bool, Query(description="Show an HTML report in the browser.")
    ] = False,
) -> Response:
    """The report in one format, as a download (HTML can be shown inline)."""
    try:
        fmt = parse_format(format)
    except ReportError as exc:
        raise validation_error(exc.message, loc=("query", "format")) from exc
    result = await _load_result(state, scan_id)
    try:
        report = await asyncio.to_thread(get_report, state.store, result, fmt)
    except DependencyError as exc:
        raise ApiError(
            400,
            f"{exc.message} {exc.hint or ''}".strip(),
            code="bad_request",
            details={"hint": exc.hint, "extra": exc.extra},
        ) from exc
    show_inline = inline and fmt == "html"
    headers = {
        "Content-Disposition": content_disposition(report.filename, inline=show_inline),
        "Cache-Control": "no-store",
    }
    if fmt == "html":
        headers["Content-Security-Policy"] = report_csp(report.content)
    return Response(
        content=report.content, media_type=report.media_type, headers=headers
    )


# ----------------------------------------------------------------- profiles


@router.get("/profiles", response_model=list[ProfileSummary], tags=["profiles"])
async def list_profiles(state: State) -> Response:
    """Every attack profile (built-in and custom), with its metadata."""
    return _json(await state.catalog.summaries())


@router.get("/profiles/{profile_id}", response_model=AttackProfile, tags=["profiles"])
async def get_profile(profile_id: str, state: State) -> Response:
    """One attack profile, payloads and matchers included."""
    profile = await state.catalog.get(profile_id)
    if profile is None:
        raise not_found(f"No attack profile with id {profile_id!r}.")
    return _json(profile)


# -------------------------------------------------------------------- specs


@router.post("/specs/preview", response_model=SpecPreview, tags=["specs"])
async def spec_preview(body: SpecPreviewRequest, state: State) -> SpecPreview:
    """Parse a spec (text or URL) and list what a scan would test.

    With only ``base_url``, look for the spec at the target's well-known
    locations first (``source`` in the response says where it was found).
    With ``mcp_endpoints`` (and ``base_url``), list those MCP servers' tools
    through the scan's scoped HTTP client and add them; without a spec that
    is an MCP-only preview, as a scan would be.
    """
    content = (
        body.spec_content if body.spec_content and body.spec_content.strip() else None
    )
    url = body.spec_url.strip() if body.spec_url and body.spec_url.strip() else None
    has_base = bool(body.base_url and body.base_url.strip())
    wants_mcp = bool(body.mcp_endpoints)
    if content is None and url is None and not has_base:
        if wants_mcp:
            raise validation_error(
                "Give base_url (the target) to list the tools of MCP endpoints.",
                loc=("body", "base_url"),
            )
        raise validation_error(
            "Provide spec_content or spec_url (or base_url to look for a spec there).",
            loc=("body", "spec_content"),
        )
    if wants_mcp and not has_base:
        raise validation_error(
            "Give base_url (the target) to list the tools of MCP endpoints.",
            loc=("body", "base_url"),
        )
    field = "spec_content" if content is not None else "spec_url" if url else "base_url"
    try:
        if content is None and url is not None:
            url = check_http_url(url, field="spec_url")
        base_url = (
            check_http_url(body.base_url, field="base_url")
            if body.base_url and body.base_url.strip()
            else None
        )
    except ValueError as exc:
        where = "base_url" if "base_url" in str(exc) else "spec_url"
        raise validation_error(str(exc), loc=("body", where)) from exc
    mcp: McpPreview | None = None
    if wants_mcp and base_url is not None:
        config = state.manager.preview_config(body, base_url=base_url)
        mcp = McpPreview(
            config,
            executor_factory=state.manager.executor_factory,
            timeout=2 * state.fetcher.timeout,
        )
        if content is None and url is None:
            field = "mcp_endpoints"
    try:
        return await preview_spec(
            spec_content=content,
            spec_url=url,
            base_url=base_url,
            fmt=body.spec_format or "auto",
            fetcher=state.fetcher,
            mcp=mcp,
        )
    except AuthError as exc:  # the default identity could not log in
        raise validation_error(spec_error_message(exc), loc=("body", "auth")) from exc
    except ChaosKittenError as exc:
        raise validation_error(spec_error_message(exc), loc=("body", field)) from exc


__all__ = ["API_PREFIX", "ServerState", "get_state", "router"]
