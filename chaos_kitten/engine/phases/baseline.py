"""Baseline: one benign request per endpoint with the default identity.

The responses are what every active check compares against (``ctx.baselines``)
and the first input of the passive checks. The phase also catches two
scan-level problems early:

* the target is unreachable (every baseline failed at the transport level) →
  the scan fails with a clear message instead of reporting nothing;
* configured credentials are rejected (every secured endpoint answers
  401/403) → a warning, because authenticated checks will be blind.
"""

from __future__ import annotations

from typing import Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.exceptions import ScanError
from chaos_kitten.models.http import ErrorKind, Exchange
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.planner import skip_destructive_reason
from chaos_kitten.planning.requests import build_baseline_request

#: Transport errors that mean "the target cannot be reached at all".
UNREACHABLE: Final = frozenset(
    {ErrorKind.CONNECT, ErrorKind.TLS, ErrorKind.PROXY, ErrorKind.TIMEOUT}
)


class BaselinePhase:
    """Send the benign baseline request of every endpoint in scope."""

    name = "baseline"
    critical = True
    sends_requests = True

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return True

    async def run(self, ctx: EngineContext) -> None:
        surface = ctx.require_surface()
        outcomes: list[Exchange] = []
        destructive_ok = ctx.config.safety.destructive_mode

        async def one(endpoint: Endpoint) -> None:
            key = endpoint.key
            try:
                spec = build_baseline_request(endpoint, surface=surface)
            except (
                Exception
            ) as exc:  # pathological schema: skip the endpoint, keep going
                reason = f"no valid request could be built: {type(exc).__name__}: {exc}"
                ctx.skipped[key] = reason
                if key in ctx.coverage:
                    ctx.coverage[key].skipped_reason = reason
                ctx.warn(f"{key}: {reason}")
                return
            ctx.base_requests[key] = spec
            if spec.destructive and not destructive_ok:
                reason = skip_destructive_reason(endpoint)
                ctx.skipped[key] = reason
                if key in ctx.coverage:
                    ctx.coverage[key].skipped_reason = reason
                return
            if "endpoint" not in spec.tags:
                spec = spec.model_copy(update={"tags": {**spec.tags, "endpoint": key}})
            mcp = ctx.check_ctx.mcp if ctx.check_ctx is not None else None
            if mcp is not None and mcp.handles(spec):
                # MCP tools are called on the default identity's session; later
                # phases reuse the request with that session's headers.
                spec = await mcp.prepare(spec)
                ctx.base_requests[key] = spec
                exchange = await mcp.route(spec, ctx.send)
            else:
                exchange = await ctx.send(spec)
            outcomes.append(exchange)
            if exchange.response is not None:
                ctx.baselines[key] = exchange

        await ctx.run_bounded(self.name, ctx.endpoints, one)
        if ctx.cancelled:
            return
        self._check_reachability(ctx, outcomes)
        self._check_credentials(ctx)

    def _check_reachability(self, ctx: EngineContext, outcomes: list[Exchange]) -> None:
        if not outcomes or ctx.config.safety.dry_run:
            return
        if any(e.response is not None for e in outcomes):
            return
        kinds = {e.error_kind for e in outcomes}
        if kinds <= UNREACHABLE:
            first = outcomes[0]
            raise ScanError(
                f"the target {ctx.config.target.base_url} is unreachable: "
                f"{first.error or first.error_kind.value}",
                hint="Is the API running? Check target.base_url (and executor.proxy).",
                failure="target_unreachable",
            )

    def _check_credentials(self, ctx: EngineContext) -> None:
        executor = ctx.require_executor()
        if "default" not in executor.identities:
            return
        secured = [
            ctx.baselines[e.key]
            for e in ctx.endpoints
            if e.requires_auth and e.key in ctx.baselines
        ]
        if secured and all(x.status in (401, 403) for x in secured):
            ctx.warn(
                f"the configured credentials were rejected: all {len(secured)} secured "
                "endpoint(s) answered 401/403 to the baseline request — authenticated "
                "checks will not see real data (check auth.identities.default)"
            )


__all__ = ["UNREACHABLE", "BaselinePhase"]
