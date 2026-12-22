"""Core detection contracts: :class:`CheckContext`, :class:`ActiveCheck`,
:class:`PassiveCheck`, and the small helpers every check shares.

The engine creates one :class:`CheckContext` per scan and gives it to every
check. Active checks are driven by the planner one :class:`AttackCase` at a
time; passive checks are run on every exchange that produced a response. All
checks are **pure with respect to the context** — they only read config /
surface / baselines and send requests through the provided scoped senders; they
never create their own HTTP clients and never mutate shared state.

Security note: responses and specs are attacker-influenced. Helpers here treat
them as data (no ``eval``), bound the work they do (:func:`similarity` is
linear-time on capped text, so huge or repetitive bodies cannot stall a scan),
and build findings whose evidence carries redacted request records produced by
the executor.
"""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar, Final, Literal

from chaos_kitten.config.schema import ChaosKittenConfig

# The text oracles read (defined in detection.text, re-exported for the checks).
from chaos_kitten.detection.text import effective_text, response_text
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity, stable_id
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile, ProfileTargets
from chaos_kitten.models.scan import UntestedCheck
from chaos_kitten.models.surface import ApiSurface, Endpoint

if TYPE_CHECKING:
    from chaos_kitten.http.mcp import McpSessions

logger = logging.getLogger("chaos_kitten.detection")

Intensity = Literal["low", "medium", "high"]
CheckScope = Literal["injection", "endpoint", "phase"]

SendFn = Callable[[RequestSpec], Awaitable[Exchange]]
BurstFn = Callable[[Sequence[RequestSpec]], Awaitable[list[Exchange]]]
#: ``identity name -> the token value it currently sends`` (``None`` if unknown).
CredentialLookup = Callable[[str], Awaitable["str | None"]]

#: Payload budget per intensity (``ctx.max_payloads()``).
_PAYLOAD_CAPS: Final[dict[str, int]] = {"low": 3, "medium": 10, "high": 10_000}

#: Characters of each body compared by :func:`similarity` (head of the body).
SIMILARITY_CAP: Final = 64 * 1024
#: Shingle length used by :func:`similarity` (character trigrams).
_SHINGLE: Final = 3


@dataclass
class CheckContext:
    """Everything a check needs, created once per scan by the engine.

    Attributes:
        config: the validated scan configuration.
        surface: the discovered API surface.
        send: send one request through the scoped, rate-limited, audited executor.
        intensity: ``"low" | "medium" | "high"`` — controls payload budget.
        identities: configured identities (``["default", "user_b", ...]``); empty
            means an unauthenticated scan.
        baselines: benign exchange per ``endpoint.key`` (default identity).
        log: a logger adapter for the scan.
        credential_lookup: optional ``async (identity) -> token`` giving the
            credential an identity *currently* sends, including tokens obtained
            at runtime by ``login`` / ``oauth2_client_credentials`` identities
            (see :meth:`identity_token`). ``None`` → static config values only.
        mcp: the scan's MCP sessions (``None`` when no MCP endpoint is
            scanned). ``send`` already routes MCP tool requests through them;
            checks use it directly only to open extra sessions (for example an
            anonymous one).
        note_hook: records a note on the coverage row of the endpoint under
            test (set by the engine per attack case; see :meth:`note`).
        untested_hook: records that the check gave no answer on the endpoint
            under test (see :meth:`untested`).
    """

    config: ChaosKittenConfig
    surface: ApiSurface
    send: SendFn
    intensity: Intensity = "medium"
    identities: Sequence[str] = ()
    baselines: dict[str, Exchange] = field(default_factory=dict)
    send_burst: BurstFn | None = None
    log: logging.LoggerAdapter[logging.Logger] = field(
        default_factory=lambda: logging.LoggerAdapter(logger, {})
    )
    credential_lookup: CredentialLookup | None = None
    mcp: McpSessions | None = None
    note_hook: Callable[[str], None] | None = None
    untested_hook: Callable[[UntestedCheck], None] | None = None

    def note(self, text: str) -> None:
        """Explain on the tested endpoint's coverage row why a test was skipped."""
        if self.note_hook is not None:
            self.note_hook(text)

    def untested(self, item: UntestedCheck) -> None:
        """Report that "no finding" on the tested endpoint is not a pass."""
        if self.untested_hook is not None:
            self.untested_hook(item)

    async def identity_token(self, identity: str = "default") -> str | None:
        """The token value ``identity`` authenticates with, when it is observable.

        Asks :attr:`credential_lookup` first (live runtime tokens); otherwise
        falls back to the static configuration: a ``bearer`` token or a header
        ``api_key`` value. Returns ``None`` for identities whose credential is
        not a token or not known (e.g. a ``login`` identity when no lookup is
        wired). Never raises.
        """
        if self.credential_lookup is not None:
            try:
                live = await self.credential_lookup(identity)
            except Exception as exc:  # a broken hook must not break a check
                self.log.debug("credential lookup for %r failed: %s", identity, exc)
                live = None
            if live:
                return live
        cfg = self.config.auth.identities.get(identity)
        if cfg is None:
            return None
        if cfg.type == "bearer" and cfg.token is not None:
            return cfg.token.get_secret_value().strip() or None
        if (
            cfg.type == "api_key"
            and cfg.value is not None
            and cfg.location == ParamLocation.HEADER
        ):
            return cfg.value.get_secret_value().strip() or None
        return None

    def baseline(self, endpoint_key: str) -> Exchange | None:
        """The cached benign response for ``endpoint_key`` (default identity)."""
        return self.baselines.get(endpoint_key)

    def max_payloads(self) -> int:
        """Payload budget for the current intensity (low=3, medium=10, high=10000)."""
        return _PAYLOAD_CAPS.get(self.intensity, 10)

    async def burst(self, specs: Sequence[RequestSpec]) -> list[Exchange]:
        """Barrier-synchronised burst, or a plain loop when none is wired."""
        if self.send_burst is not None:
            return await self.send_burst(specs)
        return [await self.send(s) for s in specs]

    def secondary_identity(self) -> str | None:
        """The first configured identity that is neither ``default`` nor an admin.

        For cross-user checks: an administrator may read everybody's objects.
        """
        for name in self.identities:
            if name != "default" and not self._is_admin(name):
                return name
        return None

    def ordinary_identity(self) -> str | None:
        """``default``, or else the first identity, without the ``admin`` role."""
        for name in ("default", *self.identities):
            if name in self.identities and not self._is_admin(name):
                return name
        return None

    def admin_identity(self) -> str | None:
        """The first identity with ``role: admin``."""
        return next((n for n in self.identities if self._is_admin(n)), None)

    def _is_admin(self, name: str) -> bool:
        config = self.config.auth.identities.get(name)
        return config is not None and config.role == "admin"

    def canary(self, case: AttackCase, index: int = 0) -> str:
        """A deterministic, unique marker token for ``case`` (xss/ssti/cmd markers)."""
        return "ck" + stable_id(case.id, index, length=10)


class ActiveCheck(ABC):
    """An active check: sends crafted requests and compares with the baseline.

    ``scope`` is ``"injection"`` (one injection point per case) or ``"endpoint"``
    (one endpoint per case, ``case.injection is None``). A check must stop after
    the first confirmed finding per case (early exit) to bound request volume.
    """

    id: ClassVar[str]
    name: ClassVar[str]
    scope: ClassVar[Literal["injection", "endpoint"]]

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        """Whether this check should run for ``(endpoint, point, profile)``.

        The default honours the profile's declared ``targets`` and the check's
        scope. Checks override to add their own preconditions (e.g. XXE only on
        XML endpoints).
        """
        if self.scope == "injection":
            if point is None:
                return False
            return point_matches_targets(profile.targets, endpoint, point)
        return point is None and endpoint_matches_targets(profile.targets, endpoint)

    @abstractmethod
    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        """Execute the check and return zero or more findings (early-exit)."""
        raise NotImplementedError


class PassiveCheck(ABC):
    """A passive check: inspects one exchange, with no extra requests.

    ``inspect`` is pure and called on every exchange that produced a response
    (baselines and attack exchanges alike). It must return findings whose ``id``
    is stable across exchanges (host-wide or per-endpoint) so the engine's dedup
    collapses them instead of flooding the report.
    """

    id: ClassVar[str]
    name: ClassVar[str]

    @abstractmethod
    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        raise NotImplementedError


# --------------------------------------------------------------------------- text


def payload_text(value: Any) -> str:
    """A string rendering of a payload value for signatures / substring checks.

    Profile payload values may be strings, numbers, or JSON structures (e.g. a
    NoSQL operator ``{"$ne": null}``). Structures render as compact JSON so a
    reflected operator can still be matched as text.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    if value is None:
        return ""
    return str(value)


def response_status(exchange: Exchange | None) -> int | None:
    return exchange.response.status if exchange and exchange.response else None


def is_success(exchange: Exchange | None) -> bool:
    status = response_status(exchange)
    return status is not None and 200 <= status < 300


def _shingles(text: str) -> Counter[str]:
    """Multiset of the character trigrams of ``text`` (``text`` itself if shorter)."""
    if len(text) < _SHINGLE:
        return Counter((text,))
    return Counter(text[i : i + _SHINGLE] for i in range(len(text) - _SHINGLE + 1))


def similarity(a: str, b: str) -> float:
    """How similar two response bodies are, in ``[0, 1]``, in linear time.

    The Dice coefficient of the character-trigram multisets of the two bodies,
    whitespace-normalized, over the first :data:`SIMILARITY_CAP` characters of
    each. Like the character-level :class:`difflib.SequenceMatcher` ratio it
    replaces, every character counts: ``1.0`` for the same content, still
    above ``0.95`` when a timestamp or a short field changes, but clearly
    lower (about ``0.6``–``0.75``) for *another record of the same shape*
    (another user's name, e-mail and hash), so "is this the same object?"
    oracles (missing auth, BOLA, JWT, the stateful phase: thresholds ``0.9``
    and above) do not confuse two users' records, and near ``0`` for a
    different kind of answer (an error instead of a result). Two empty (or
    whitespace-only) bodies are identical; an empty body is not similar to a
    non-empty one.

    Unlike :class:`difflib.SequenceMatcher` (quadratic or worse: tens of
    seconds on a 2 MiB repetitive body) the work is bounded and linear, so a
    hostile target cannot stall the scan with the responses it chooses.
    """
    if a == b:
        return 1.0
    na = " ".join(a[:SIMILARITY_CAP].split())
    nb = " ".join(b[:SIMILARITY_CAP].split())
    if na == nb:
        return 1.0
    if not na or not nb:
        return 0.0
    sa, sb = _shingles(na), _shingles(nb)
    return 2.0 * sum((sa & sb).values()) / (sum(sa.values()) + sum(sb.values()))


# --------------------------------------------------------------- target matching


def _normalized_name(point: InjectionPoint) -> str:
    """``userId`` / ``/user/email`` → ``user_id`` / ``user_email`` for field globs."""
    tokens = name_tokens(point.display_name)
    return "_".join(tokens) if tokens else point.display_name.lower()


def _field_matches(name: str, patterns: Sequence[str]) -> bool:
    from fnmatch import fnmatchcase

    norm = name.lower()
    for raw in patterns:
        pat = raw.lower()
        if fnmatchcase(norm, pat):
            return True
        # Also try the glob against the raw (unsplit) lowercased name so a
        # pattern like ``*id`` matches ``userid`` even without token splitting.
        if "*" not in pat and "?" not in pat and pat == norm:
            return True
    return False


def point_matches_targets(
    targets: ProfileTargets, endpoint: Endpoint, point: InjectionPoint
) -> bool:
    """Whether an injection point satisfies a profile's ``targets`` filters."""
    if targets.locations and point.location not in targets.locations:
        return False
    if targets.json_types and point.json_type not in targets.json_types:
        return False
    if targets.fields:
        name = _normalized_name(point)
        raw = point.display_name.lower()
        if not (
            _field_matches(name, targets.fields) or _field_matches(raw, targets.fields)
        ):
            return False
    return endpoint_matches_targets(targets, endpoint)


def endpoint_matches_targets(targets: ProfileTargets, endpoint: Endpoint) -> bool:
    """Whether an endpoint satisfies a profile's endpoint-level ``targets`` filters."""
    from fnmatch import fnmatchcase

    if targets.methods and endpoint.method not in targets.methods:
        return False
    if targets.paths:
        path = endpoint.path.lower()
        if not any(fnmatchcase(path, p.lower()) for p in targets.paths):
            return False
    if (
        targets.requires_auth is not None
        and endpoint.requires_auth != targets.requires_auth
    ):
        return False
    if targets.content_types and endpoint.request_body is not None:
        media = endpoint.request_body.media_type.lower()
        wanted = {c.lower() for c in targets.content_types}
        alts = {m.lower() for m in endpoint.request_body.alternative_media_types}
        if media not in wanted and not (alts & wanted):
            return False
    return True


# --------------------------------------------------------------------- findings


def make_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    description: str,
    evidence: Evidence,
    method: str | None,
    path: str | None,
    category: str | None = None,
    profile: AttackProfile | None = None,
    point: InjectionPoint | None = None,
    payload: str | None = None,
    cwe: list[str] | None = None,
    owasp: list[str] | None = None,
    remediation: str | None = None,
    references: list[str] | None = None,
    tags: list[str] | None = None,
) -> Finding:
    """Build a fully-populated :class:`Finding`.

    Profile-provided metadata (category, CWE, OWASP, remediation, references) is
    used as the default and overridden only when the check passes an explicit
    value — detectors prefer the profile's curated text.
    """
    parameter = point.display_name if point is not None else None
    location: ParamLocation | None = point.location if point is not None else None
    return Finding(
        rule_id=rule_id,
        title=title,
        category=category or (profile.category if profile is not None else "other"),
        severity=severity,
        confidence=confidence,
        description=description,
        method=method,
        path=path,
        parameter=parameter,
        location=location,
        payload=payload,
        evidence=evidence,
        remediation=remediation
        if remediation is not None
        else (profile.remediation if profile else ""),
        references=list(
            references
            if references is not None
            else (profile.references if profile else [])
        ),
        cwe=list(cwe if cwe is not None else (profile.cwe if profile else [])),
        owasp=list(owasp if owasp is not None else (profile.owasp if profile else [])),
        profile_id=profile.id if profile is not None else None,
        tags=list(tags or (profile.tags if profile else [])),
    )


__all__ = [
    "ActiveCheck",
    "BurstFn",
    "CheckContext",
    "CheckScope",
    "CredentialLookup",
    "Intensity",
    "PassiveCheck",
    "SIMILARITY_CAP",
    "SendFn",
    "effective_text",
    "endpoint_matches_targets",
    "is_success",
    "make_finding",
    "payload_text",
    "point_matches_targets",
    "response_status",
    "response_text",
    "similarity",
]
