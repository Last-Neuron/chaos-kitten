"""Race-condition bursts on single-use actions (``scan.race``).

Candidates are ``POST`` / ``PUT`` / ``PATCH`` endpoints whose path, operation
id or summary names a single-use or balance-changing action (redeem, coupon,
voucher, transfer, withdraw, apply, vote, like, purchase, checkout, claim,
invite). A burst changes server state, so the phase only runs in
``safety.destructive_mode``; otherwise every candidate gets a coverage note
saying why it was skipped.

The oracle needs *single-use semantics* first, observed sequentially: the
action succeeds once and an immediate identical repeat is refused (400, 403,
409, 410 or 422 — not 429, which is rate limiting). Only then is a
barrier-synchronised burst of ``N`` identical requests sent
(:meth:`~chaos_kitten.engine.context.EngineContext.send_burst`; ``N`` is the
race profile's ``options.burst``, default 10). More than one 2xx in the burst
means the check-then-act is not atomic → ``race.condition`` (high, firm).
Anything else is no finding.

Fresh state: where the action works on an item a collection ``POST`` creates
(``POST /coupons`` → ``POST /coupons/{id}/redeem``) the phase creates one
resource for the sequential probe and a second, untouched one for the burst.
Otherwise the state is shared: the baseline request was the first use, the
sequential repeat must be refused, and the burst goes to a second identity
(``user_b``, for whom per-user single-use state is still fresh) when one is
configured, else to the default identity.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import is_success, make_finding, response_status
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.phases.stateful import (
    ResourceChain,
    build_chains,
    extract_id,
    find_chain,
)
from chaos_kitten.http import MAX_BURST
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import build_baseline_request, with_identity

logger = logging.getLogger(__name__)

PHASE: Final = "race"

#: Words (path segments, operation id, summary) naming single-use or
#: balance-changing actions.
RACE_KEYWORDS: Final = frozenset(
    {
        "redeem",
        "redeems",
        "redemption",
        "coupon",
        "coupons",
        "voucher",
        "vouchers",
        "transfer",
        "transfers",
        "withdraw",
        "withdraws",
        "withdrawal",
        "withdrawals",
        "apply",
        "applies",
        "vote",
        "votes",
        "upvote",
        "downvote",
        "like",
        "likes",
        "purchase",
        "purchases",
        "checkout",
        "claim",
        "claims",
        "invite",
        "invites",
        "invitation",
        "invitations",
    }
)
#: Statuses of a sequential repeat that show single-use semantics.
REFUSALS: Final = frozenset({400, 403, 409, 410, 422})
#: Default burst size (overridable with the race profile's ``options.burst``).
DEFAULT_BURST: Final = 10
#: Concurrent successes kept as evidence (the engine keeps three exchanges per
#: finding: the refused sequential repeat and two concurrent wins).
MAX_EVIDENCE: Final = 2
#: Coverage notes kept per endpoint.
MAX_NOTES: Final = 20

SKIP_NOT_DESTRUCTIVE: Final = (
    "race: skipped — a race burst changes server state; enable safety.destructive_mode "
    "(--allow-destructive) to test it"
)

DEFAULT_REMEDIATION: Final = (
    "Make state-changing operations atomic: check and consume single-use resources "
    "(coupons, balances, votes, invitations) in one guarded operation — a transaction "
    "with row locking (SELECT … FOR UPDATE), an atomic compare-and-set or a unique "
    "constraint — and require idempotency keys on payment and transfer flows."
)


def race_keyword(endpoint: Endpoint) -> str | None:
    """The action word that makes ``endpoint`` a race candidate, or ``None``."""
    if endpoint.method not in ("POST", "PUT", "PATCH") or endpoint.graphql is not None:
        return None
    words: list[str] = []
    for segment in endpoint.path.split("/"):
        if segment and not segment.startswith("{"):
            words.extend(name_tokens(segment))
    words.extend(name_tokens(endpoint.operation_id))
    words.extend(name_tokens(endpoint.summary))
    return next((w for w in words if w in RACE_KEYWORDS), None)


def burst_size(profile: AttackProfile | None) -> int:
    """``options.burst`` of the race profile, clamped to ``2…MAX_BURST``."""
    raw = (
        profile.options.get("burst", DEFAULT_BURST)
        if profile is not None
        else DEFAULT_BURST
    )
    try:
        size = int(raw)
    except (TypeError, ValueError):
        size = DEFAULT_BURST
    return max(2, min(MAX_BURST, size))


@dataclass
class _Probe:
    """What the sequential probe showed (single-use semantics)."""

    first: Exchange
    repeat: Exchange


@dataclass
class _Outcome:
    burst: list[Exchange]
    identity: str
    strategy: str

    @property
    def successes(self) -> list[Exchange]:
        return [e for e in self.burst if is_success(e)]


class RacePhase:
    """Barrier-synchronised bursts on single-use actions (see the module docstring)."""

    name = PHASE
    critical = False
    sends_requests = True

    def __init__(self) -> None:
        self._findings = 0

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return bool(config.scan.race)

    async def run(self, ctx: EngineContext) -> None:
        self._findings = 0
        candidates = [
            (e, kw)
            for e in ctx.endpoints
            if e.key not in ctx.skipped and (kw := race_keyword(e)) is not None
        ]
        if not candidates:
            ctx.progress(self.name, 0, 0, force=True)
            ctx.log(
                "info",
                "race: no single-use or balance-changing endpoint found "
                "(redeem, coupon, transfer, vote, checkout, …)",
            )
            return
        if not ctx.config.safety.destructive_mode:
            for endpoint, _keyword in candidates:
                self._note(ctx, endpoint.key, SKIP_NOT_DESTRUCTIVE)
            ctx.progress(self.name, 0, 0, force=True)
            ctx.log(
                "info",
                f"race: {len(candidates)} candidate endpoint(s) skipped — race tests need "
                "safety.destructive_mode",
            )
            return
        profile = _profile(ctx)
        size = burst_size(profile)
        chains = build_chains(
            [e for e in ctx.endpoints if e.key not in ctx.skipped], require_read=False
        )

        async def worker(item: tuple[Endpoint, str]) -> None:
            await self._test(ctx, item[0], chains, size, profile)

        # One candidate at a time: a burst must not compete with other traffic.
        done = await ctx.run_bounded(self.name, candidates, worker, concurrency=1)
        if done < len(candidates) and not ctx.cancelled:
            reason = ctx.budget_stop_reason() or "the scan stopped early"
            ctx.mark_incomplete(
                f"{reason}: {len(candidates) - done} race candidate(s) not tested"
            )
        ctx.log(
            "info",
            f"race: tested {done} candidate endpoint(s) with bursts of {size}; "
            f"{self._findings} race condition(s)",
        )

    # ------------------------------------------------------------- helpers

    def _note(self, ctx: EngineContext, key: str, text: str) -> None:
        record = ctx.coverage.get(key)
        if record is None or text in record.notes or len(record.notes) >= MAX_NOTES:
            return
        record.notes.append(text)

    def _tagged(self, spec: RequestSpec, endpoint: Endpoint, step: str) -> RequestSpec:
        tags = {**spec.tags, "endpoint": endpoint.key, "phase": PHASE, "step": step}
        return spec.model_copy(update={"tags": tags, "retry": False})

    async def _test(
        self,
        ctx: EngineContext,
        endpoint: Endpoint,
        chains: list[ResourceChain],
        size: int,
        profile: AttackProfile | None,
    ) -> None:
        base = ctx.base_requests.get(endpoint.key)
        if base is None:
            self._note(ctx, endpoint.key, "race: skipped (no baseline request)")
            return
        chain = find_chain(chains, endpoint)
        if chain is not None:
            result = await self._fresh(ctx, endpoint, chain, size)
        else:
            result = await self._shared(ctx, endpoint, base, size)
        if result is None:
            return
        probe, outcome = result
        wins = outcome.successes
        if len(wins) >= 2:
            await ctx.add_finding(_finding(endpoint, probe, outcome, size, profile))
            self._findings += 1
            self._note(
                ctx,
                endpoint.key,
                f"race: {len(wins)}/{size} concurrent requests succeeded (race condition)",
            )
        else:
            self._note(
                ctx,
                endpoint.key,
                f"race: {len(wins)}/{size} concurrent requests succeeded; no race observed "
                f"({outcome.strategy})",
            )

    def _single_use(
        self, ctx: EngineContext, endpoint: Endpoint, first: Exchange, repeat: Exchange
    ) -> bool:
        if not is_success(first):
            status = response_status(first)
            self._note(
                ctx,
                endpoint.key,
                f"race: skipped — the action does not succeed (HTTP {status if status is not None else first.error_kind.value})",
            )
            return False
        if is_success(repeat):
            self._note(
                ctx,
                endpoint.key,
                "race: skipped — not single-use (an immediate sequential repeat also succeeded)",
            )
            return False
        status = response_status(repeat)
        if status not in REFUSALS:
            shown = f"HTTP {status}" if status is not None else repeat.error_kind.value
            self._note(
                ctx,
                endpoint.key,
                f"race: skipped — inconclusive sequential repeat ({shown})",
            )
            return False
        return True

    # ------------------------------------------------------------ strategies

    async def _shared(
        self, ctx: EngineContext, endpoint: Endpoint, base: RequestSpec, size: int
    ) -> tuple[_Probe, _Outcome] | None:
        first = ctx.baselines.get(endpoint.key)
        if first is None:
            self._note(
                ctx,
                endpoint.key,
                "race: skipped (the baseline request got no response)",
            )
            return None
        if not is_success(first):
            self._single_use(ctx, endpoint, first, first)
            return None
        repeat = await ctx.send(self._tagged(base, endpoint, "sequential repeat"))
        if not self._single_use(ctx, endpoint, first, repeat) or ctx.should_stop():
            return None
        other = ctx.require_check_ctx().secondary_identity()
        identity = other or "default"
        spec = self._tagged(with_identity(base, identity), endpoint, "burst")
        burst = await ctx.send_burst([spec] * size)
        strategy = (
            f"shared state; burst as {identity!r}"
            if other
            else "shared state already used by the baseline request"
        )
        return _Probe(first, repeat), _Outcome(burst, identity, strategy)

    async def _create(
        self, ctx: EngineContext, chain: ResourceChain
    ) -> tuple[RequestSpec, str] | None:
        base = ctx.base_requests.get(chain.create.key)
        if base is None:
            try:
                base = build_baseline_request(chain.create, surface=ctx.surface)
            except Exception:
                return None
        spec = self._tagged(base, chain.create, "create fresh resource")
        created = await ctx.send(spec)
        if not is_success(created):
            return None
        found = extract_id(created, chain.id_param, chain.resource)
        return (spec, found) if found is not None else None

    def _action(
        self,
        ctx: EngineContext,
        endpoint: Endpoint,
        chain: ResourceChain,
        create: RequestSpec,
        id_value: str,
        step: str,
    ) -> RequestSpec | None:
        values = dict(create.path_params)
        values[chain.id_param] = id_value
        try:
            spec = build_baseline_request(
                endpoint, surface=ctx.surface, path_values=values
            )
        except Exception as exc:  # pathological schema
            logger.debug("no request for %s: %s", endpoint.key, exc)
            return None
        return self._tagged(spec, endpoint, step)

    async def _fresh(
        self, ctx: EngineContext, endpoint: Endpoint, chain: ResourceChain, size: int
    ) -> tuple[_Probe, _Outcome] | None:
        probe_parent = await self._create(ctx, chain)
        if probe_parent is None:
            self._note(
                ctx,
                endpoint.key,
                f"race: skipped — could not create a fresh resource with {chain.create.key}",
            )
            return None
        action = self._action(
            ctx,
            endpoint,
            chain,
            probe_parent[0],
            probe_parent[1],
            "sequential first use",
        )
        if action is None:
            return None
        first = await ctx.send(action)
        repeat = await ctx.send(self._tagged(action, endpoint, "sequential repeat"))
        if not self._single_use(ctx, endpoint, first, repeat) or ctx.should_stop():
            return None
        burst_parent = await self._create(ctx, chain)
        if burst_parent is None:
            self._note(
                ctx,
                endpoint.key,
                "race: skipped — could not create a second fresh resource",
            )
            return None
        spec = self._action(
            ctx, endpoint, chain, burst_parent[0], burst_parent[1], "burst"
        )
        if spec is None:
            return None
        burst = await ctx.send_burst([spec] * size)
        strategy = f"fresh resource {burst_parent[1]!r} from {chain.create.key}"
        return _Probe(first, repeat), _Outcome(
            burst, spec.identity or "default", strategy
        )


def _profile(ctx: EngineContext) -> AttackProfile | None:
    found = ctx.profiles_for("race")
    return found[0] if found else None


def _finding(
    endpoint: Endpoint,
    probe: _Probe,
    outcome: _Outcome,
    size: int,
    profile: AttackProfile | None,
) -> Finding:
    wins = outcome.successes
    refused = response_status(probe.repeat)
    statuses = sorted(
        {s for s in (response_status(e) for e in outcome.burst) if s is not None}
    )
    return make_finding(
        rule_id="race.condition",
        title="Race condition on a single-use action",
        severity=Severity.HIGH,
        confidence=Confidence.FIRM,
        description=(
            f"{endpoint.method} {endpoint.path} behaves as a single-use action when called "
            f"sequentially: the first request succeeded (HTTP {response_status(probe.first)}) and "
            f"an immediate identical repeat was refused (HTTP {refused}). Yet {len(wins)} of "
            f"{size} identical requests released at the same moment succeeded "
            f"({outcome.strategy}): the check and the state change are not atomic "
            "(time-of-check to time-of-use), so the action can be performed several times — "
            "redeeming a coupon twice, spending a balance twice, voting repeatedly."
        ),
        evidence=Evidence(
            summary=f"{len(wins)}/{size} concurrent requests succeeded; a sequential repeat is refused (HTTP {refused}).",
            matched=[
                f"{len(wins)} of {size} concurrent requests succeeded",
                f"sequential repeat refused with HTTP {refused}",
                "burst statuses: " + ", ".join(str(s) for s in statuses),
            ],
            # The sequential first use is the reference; then the refused repeat
            # and the concurrent successes that should have been refused.
            exchanges=[probe.repeat, *wins[:MAX_EVIDENCE]],
            baseline=probe.first,
        ),
        method=endpoint.method,
        path=endpoint.path,
        category=profile.category if profile else "business-logic",
        profile=profile,
        payload=f"{size} identical concurrent requests",
        cwe=list(profile.cwe) if profile else ["CWE-362"],
        owasp=list(profile.owasp)
        if profile
        else [
            "API6:2023 Unrestricted Access to Sensitive Business Flows",
            "A04:2021 Insecure Design",
        ],
        remediation=profile.remediation if profile else DEFAULT_REMEDIATION,
        references=list(profile.references)
        if profile
        else ["https://portswigger.net/web-security/race-conditions"],
        tags=["race-condition", "concurrency"],
    )


__all__ = [
    "DEFAULT_BURST",
    "RACE_KEYWORDS",
    "REFUSALS",
    "RacePhase",
    "burst_size",
    "race_keyword",
]
