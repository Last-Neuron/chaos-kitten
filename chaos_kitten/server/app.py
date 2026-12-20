"""The FastAPI application: API routes, SPA hosting, middleware and lifecycle."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import Response
from starlette.middleware.cors import CORSMiddleware
from starlette.routing import BaseRoute

from chaos_kitten._version import __version__
from chaos_kitten.server.catalog import ProfileCatalog
from chaos_kitten.server.errors import ApiError, install_error_handlers
from chaos_kitten.server.manager import ScanManager, ServerRunStore
from chaos_kitten.server.routes import API_PREFIX, ServerState, router
from chaos_kitten.server.security import (
    GuardMiddleware,
    SecurityHeadersMiddleware,
    is_api_path,
)
from chaos_kitten.server.settings import ServerSettings
from chaos_kitten.server.specs import SpecFetcher
from chaos_kitten.server.static import StaticSite

logger = logging.getLogger(__name__)


def create_app(
    settings: ServerSettings | None = None,
    *,
    manager: ScanManager | None = None,
    fetcher: SpecFetcher | None = None,
    catalog: ProfileCatalog | None = None,
) -> FastAPI:
    """Build the dashboard server application.

    Args:
        settings: server settings (defaults: loopback, no token).
        manager: scan manager to use (tests inject one with a fake engine);
            by default one is built from ``settings``.
        fetcher: spec downloader for previews (tests inject a mock transport).
        catalog: attack-profile catalog.

    Raises:
        ConfigError: ``settings.scan_defaults`` is not a valid configuration.
    """
    settings = settings or ServerSettings()
    if manager is None:
        store = ServerRunStore(settings.resolved_data_dir())
        manager = ScanManager(
            store,
            max_concurrent=settings.max_concurrent_scans,
            max_queued=settings.max_queued_scans,
            scan_defaults=settings.scan_defaults,
        )
    state = ServerState(
        settings=settings,
        store=manager.store,
        manager=manager,
        catalog=catalog or ProfileCatalog(manager.default_config.scan.profile_dirs),
        fetcher=fetcher or SpecFetcher(timeout=settings.spec_fetch_timeout),
    )
    site = StaticSite(settings.resolved_static_dir())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            state.store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as exc:
            logger.warning(
                "cannot create the data directory %s: %s", state.store.root, exc
            )
        if not site.built:
            logger.warning(
                "the dashboard is not built (no %s); serving a help page instead "
                "(cd dashboard && npm ci && npm run build)",
                site.index_file,
            )
        yield
        await state.manager.shutdown(settings.shutdown_timeout)

    app = FastAPI(
        title="Chaos Kitten",
        version=__version__,
        description="REST API of the Chaos Kitten dashboard (`chaos-kitten serve`).",
        docs_url=None,
        redoc_url=None,
        openapi_url=f"{API_PREFIX}/openapi.json",
        lifespan=lifespan,
    )
    app.state.chaos_kitten = state
    app.state.api_route_patterns = [
        route.path_regex
        for route in router.routes
        if isinstance(route, BaseRoute) and hasattr(route, "path_regex")
    ]
    install_error_handlers(app)
    app.include_router(router)

    @app.api_route(
        "/{full_path:path}", methods=["GET", "HEAD"], include_in_schema=False
    )
    async def spa(full_path: str, request: Request) -> Response:
        path = request.url.path
        if is_api_path(path):
            raise ApiError(
                404, f"Nothing here: {request.method} {path}", code="not_found"
            )
        # File lookups and stat() calls are blocking: keep them off the event loop.
        return await asyncio.to_thread(site.response, request, path)

    # Middleware: the last added runs first (outermost).
    app.add_middleware(GuardMiddleware, settings=settings)
    if settings.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=list(settings.cors_origins),
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["Authorization", "Content-Type", "Last-Event-ID", "Accept"],
            expose_headers=["Content-Disposition", "Location"],
            allow_credentials=False,
            max_age=600,
        )
    app.add_middleware(SecurityHeadersMiddleware)
    return app


def app_state(app: Any) -> ServerState:
    """The :class:`ServerState` of an app built by :func:`create_app`."""
    state: ServerState = app.state.chaos_kitten
    return state


__all__ = ["app_state", "create_app"]
