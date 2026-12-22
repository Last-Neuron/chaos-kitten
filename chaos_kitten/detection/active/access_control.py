"""Endpoint-level access-control checks: missing auth, BOLA, mass assignment.

These are differential checks, not payload fuzzers:

* :class:`AuthMissingCheck` replays the benign request with no credentials and
  flags a protected endpoint that still returns a 2xx body similar to the
  authenticated baseline.
* :class:`BolaCheck` fetches the default identity's object as a second identity
  (cross-user access), or, without a second identity, enumerates adjacent ids.
  When the example id of the API description does not work or proves nothing, it
  finds an object of the default identity in what the API lists. An endpoint it
  gets no answer for is reported as untested, never as clean.
  Both modes send an anonymous control (an object that anyone can fetch is
  public, not a BOLA) and the cross-user result is only *firm* when the object
  is shown to belong to the default identity. Only safe methods are replayed
  unless ``safety.destructive_mode`` is on, and neighbouring objects are never
  touched with a state-changing method.
* :class:`MassAssignmentCheck` adds privileged properties that are absent from
  the declared schema and flags those the server accepted (2xx) and reflected
  in the response or persisted (read back with a GET). In safe mode an update
  (``PUT``/``PATCH``, ``POST /items/{id}``) never writes them into an object
  the scan did not create: the check creates one of its own through the
  collection's ``POST`` and updates that one, or skips the endpoint (with a
  coverage note) when it cannot.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from itertools import islice
from typing import Any, Final, Literal
from urllib.parse import urljoin, urlsplit

from chaos_kitten.detection.active.jwt import jwt_claims
from chaos_kitten.detection.active.own_objects import (
    MAX_KEYS,
    OwnObject,
    find_own_objects,
    may_read,
)
from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    is_success,
    make_finding,
    response_status,
    response_text,
    similarity,
)
from chaos_kitten.detection.passive.redact import redact_exchange
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.schemas import object_properties
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, JsonBody, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import UntestedCheck
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import (
    build_baseline_request,
    with_identity,
    without_auth,
)

_DEFAULT_ID_PATTERNS = (
    "id",
    "*_id",
    "*id",
    "uuid",
    "guid",
    "uid",
    "*_ref",
    "ref",
    "*key",
)

#: Methods that never change server state; anything else is a write.
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})

#: Two responses at or above this similarity show the same object.
_SAME_OBJECT: Final = 0.9

_PLACEHOLDER: Final = re.compile(r"\{([^{}/]+)\}")
#: Coverage note of a safe-mode update the mass-assignment check cannot test.
MASS_ASSIGNMENT_SAFE_SKIP: Final = (
    "mass_assignment: skipped (it would write privileged fields into an existing "
    "object, and the scan could not create one of its own to update; enable "
    "safety.destructive_mode to test it)"
)


def _norm_key(key: str) -> str:
    return re.sub(r"[\s_\-.]", "", str(key)).lower()


def _snake(key: str) -> str:
    tokens = name_tokens(str(key))
    return "_".join(tokens) if tokens else str(key).lower()


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None


def mark_write(spec: RequestSpec, unsafe: bool) -> RequestSpec:
    """Flag a replay of a state-changing request so the executor's safety policy sees it."""
    if unsafe and not spec.destructive:
        spec = spec.model_copy(update={"destructive": True})
    return spec


class AuthMissingCheck(ActiveCheck):
    id = "auth_missing"
    name = "Missing Authentication"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return point is None

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        baseline = ctx.baseline(case.endpoint_key)
        has_creds = ctx.config.auth.has_credentials
        min_sim = float(profile.options.get("min_body_similarity", 0.9))

        # Primary: a declared-secured endpoint that answers without credentials.
        if endpoint.requires_auth and is_success(baseline) and baseline is not None:
            unauth = await ctx.send(without_auth(case.base_request))
            if is_success(unauth):
                sim = similarity(response_text(unauth), response_text(baseline))
                if sim < min_sim:
                    # The baseline may be stale (collections grow while the scan
                    # runs): compare with a fresh authenticated response too.
                    fresh = await ctx.send(case.base_request)
                    if is_success(fresh):
                        fresh_sim = similarity(
                            response_text(unauth), response_text(fresh)
                        )
                        if fresh_sim > sim:
                            sim, baseline = fresh_sim, fresh
                if sim >= min_sim:
                    return [
                        make_finding(
                            rule_id="auth.missing",
                            title="Missing authentication on a protected endpoint",
                            severity=Severity.HIGH,
                            confidence=Confidence.FIRM,
                            description=(
                                "The endpoint is declared as requiring authentication, but a request "
                                "with all credentials stripped returned a 2xx response substantially "
                                f"identical to the authenticated baseline (similarity {sim:.2f}), so "
                                "the protected resource is served without any credentials."
                            ),
                            evidence=Evidence(
                                summary="Unauthenticated request returned the protected resource.",
                                matched=[
                                    f"unauthenticated HTTP {unauth.response.status if unauth.response else '?'}"
                                ],
                                exchanges=[unauth],
                                baseline=baseline,
                            ),
                            method=endpoint.method,
                            path=endpoint.path,
                            profile=profile,
                        )
                    ]
            return []

        # Secondary (tentative): a public endpoint that returns sensitive data.
        if not endpoint.requires_auth and has_creds:
            unauth = await ctx.send(without_auth(case.base_request))
            if is_success(unauth) and _looks_sensitive(response_text(unauth)):
                return [
                    make_finding(
                        rule_id="auth.unauthenticated_sensitive",
                        title="Sensitive data served without authentication",
                        severity=Severity.INFO,
                        confidence=Confidence.TENTATIVE,
                        description=(
                            "A public (not declared-secured) endpoint returns data that looks "
                            "sensitive without any credentials. Confirm whether it should be public."
                        ),
                        evidence=Evidence(
                            summary="Unauthenticated 2xx response contains sensitive-looking data.",
                            matched=["sensitive signature in unauthenticated response"],
                            exchanges=[_redact_secrets(unauth)],
                            baseline=_redact_secrets(baseline)
                            if baseline is not None
                            else None,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        cwe=["CWE-306"],
                    )
                ]
        return []


# ------------------------------------------------------------------------- BOLA

#: Path segments (last literal) of endpoints that describe the caller itself.
_SELF_SEGMENTS: Final = (
    "me",
    "whoami",
    "userinfo",
    "self",
    "myself",
    "current_user",
    "currentuser",
    "current",
    "profile",
    "my_profile",
    "account",
    "my_account",
    "session",
    "user",
)
#: JSON keys whose value identifies a principal (normalised snake_case).
_IDENTITY_KEYS: Final = frozenset(
    {
        "id",
        "uid",
        "user_id",
        "userid",
        "sub",
        "username",
        "user_name",
        "login",
        "email",
        "mail",
        "email_address",
        "account_id",
        "uuid",
        "guid",
        "handle",
        "name",
        "display_name",
        "full_name",
        "preferred_username",
        "nickname",
        "customer_id",
        "member_id",
        "principal",
        "principal_id",
        "client_id",
        "oid",
        "upn",
        "unique_name",
    }
)
#: Identity keys that name one account.
_ACCOUNT_KEYS: Final = ("id", "user_id", "uid", "sub", "email", "username")
#: Object keys whose (numeric) value names the object's owner.
_OWNER_KEYS: Final = frozenset(
    {
        "user_id",
        "userid",
        "owner_id",
        "ownerid",
        "owner",
        "created_by",
        "creator_id",
        "author_id",
        "account_id",
        "customer_id",
        "member_id",
        "profile_id",
        "uid",
        "sub",
        "user",
    }
)
#: Collections whose items *are* principals (``/users/{id}`` is user ``id``'s record).
_PRINCIPAL_COLLECTIONS: Final = frozenset(
    {
        "users",
        "user",
        "accounts",
        "account",
        "members",
        "member",
        "customers",
        "customer",
        "profiles",
        "profile",
        "people",
        "persons",
        "employees",
        "employee",
        "players",
        "students",
        "patients",
        "clients",
    }
)
_MAX_LEAVES: Final = 2000


@dataclass
class _Markers:
    """Identifying values of one identity (canonical strings)."""

    strings: set[str] = field(default_factory=set)
    numbers: set[str] = field(default_factory=set)
    #: The same values by key, as the API spells them.
    fields: dict[str, Any] = field(default_factory=dict)

    def add(self, key: str, value: Any) -> None:
        canon = _canon(value)
        if canon is None:
            return
        self.fields.setdefault(key, value)
        kind, text = canon
        (self.numbers if kind == "num" else self.strings).add(text)

    def __bool__(self) -> bool:
        return bool(self.strings or self.numbers)

    def own_id(self, parameter: str, resource: str) -> str | None:
        """This identity's value for ``/users/{parameter}`` or ``?user_id=``."""
        name = _snake(parameter)
        for key in (name, "id", "user_id", "uid", "uuid", "sub"):
            value = self.fields.get(key)
            if value is not None and (
                key == name or name.rpartition("_")[2] in ("id", "uid", "uuid", "guid")
            ):
                return str(value)
        return None


def _canon(value: Any) -> tuple[str, str] | None:
    """``("num", "42")`` / ``("str", "alice")`` for identifying scalars, else ``None``."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return "num", str(value)
    if isinstance(value, float) and value.is_integer():
        return "num", str(int(value))
    if isinstance(value, str):
        text = value.strip()
        if text.isascii() and text.isdigit() and len(text) <= 18:
            return "num", str(int(text))
        if 3 <= len(text) <= 256:
            return "str", text.lower()
    return None


def _leaves(data: Any, *, max_depth: int = 5) -> Iterator[tuple[str, Any]]:
    """``(snake_case key, scalar value)`` pairs of a JSON document (bounded walk)."""
    budget = [_MAX_LEAVES]

    def walk(node: Any, depth: int) -> Iterator[tuple[str, Any]]:
        if depth > max_depth or budget[0] <= 0:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                budget[0] -= 1
                if budget[0] <= 0:
                    return
                if isinstance(value, (dict, list)):
                    yield from walk(value, depth + 1)
                else:
                    yield _snake(str(key)), value
        elif isinstance(node, list):
            for item in node:
                if budget[0] <= 0:
                    return
                yield from walk(item, depth + 1)

    yield from walk(data, 0)


def _identity_fields(data: Any, *, max_depth: int = 3) -> dict[str, Any]:
    """Identity-ish scalar fields of a document, first occurrence per key."""
    out: dict[str, Any] = {}
    for key, value in _leaves(data, max_depth=max_depth):
        if key in _IDENTITY_KEYS and key not in out and _canon(value) is not None:
            out[key] = value
    return out


def _config_fields(ctx: CheckContext, identity: str) -> dict[str, Any]:
    """Non-secret identifying values of ``identity`` from the configuration."""
    cfg = ctx.config.auth.identities.get(identity)
    out: dict[str, Any] = {}
    if cfg is None:
        return out
    if cfg.username:
        out["username"] = cfg.username
    if cfg.client_id:
        out["client_id"] = cfg.client_id
    if cfg.login is not None:
        for key, value in cfg.login.body.items():
            snake = _snake(str(key))
            if snake in _IDENTITY_KEYS and isinstance(value, (str, int)):
                out[snake] = value
    return out


#: Why an operation got no answer from the BOLA check.
BOLA_SAFE_MODE: Final = "it changes data, which needs --allow-destructive"
BOLA_ONE_USER: Final = (
    "it needs a second user; only one is configured (auth.identities.user_b)"
)
BOLA_NO_USER: Final = "it needs two users; none is configured (auth.identities)"


@dataclass(frozen=True)
class _Verdict:
    """What one object says: ``safe``, ``broken`` (proven), ``unclear``, or
    ``shared`` (the API lists it to both users and it names no owner)."""

    kind: Literal["safe", "broken", "unclear", "shared"]
    finding: Finding | None = None
    why: str = ""
    #: The object is the first user's, so what is shared elsewhere settles nothing.
    owned: bool = False


def _no_answer(
    ctx: CheckContext,
    reason: str,
    *,
    outcome: Literal["not_tested", "unclear"] = "not_tested",
    blocking: bool,
) -> None:
    ctx.untested(
        UntestedCheck(check="bola", outcome=outcome, reason=reason, blocking=blocking)
    )


def _declared_shared(endpoint: Endpoint, ctx: CheckContext) -> bool:
    from chaos_kitten.planning.planner import matches_endpoint_pattern

    return any(matches_endpoint_pattern(endpoint, p) for p in ctx.config.auth.shared)


def _expects_answer(
    endpoint: Endpoint, point: InjectionPoint, ctx: CheckContext
) -> bool:
    """Whether a CI gate may count on this operation being tested.

    Not when the API description says that it is public while others need a
    login, nor for a query parameter such as ``category_id``, which filters a
    list more often than it addresses somebody's object.
    """
    if point.location != ParamLocation.PATH and _snake(point.name) not in _OWNER_KEYS:
        return False
    return endpoint.requires_auth or not any(
        e.requires_auth for e in ctx.surface.endpoints
    )


def _shows_object(exchange: Exchange) -> bool:
    """A 2xx answer with something in it (an empty list has no owner)."""
    text = response_text(exchange).strip()
    if not is_success(exchange) or not text:
        return False
    data = _parse_json(text)
    if isinstance(data, dict) and data:
        nested = [v for v in data.values() if isinstance(v, (dict, list))]
        lists = [v for v in nested if isinstance(v, list)]
        # {"items": [], "total": 0}: a page without objects
        return not (
            lists
            and not any(nested)
            and all(
                v is None or isinstance(v, (int, float, list, dict))
                for v in data.values()
            )
        )
    return not isinstance(data, (dict, list)) or bool(data)


def _address(request: RequestSpec) -> str:
    return json.dumps([request.path_params, request.query], sort_keys=True)


def _is_principal(segment: str) -> bool:
    return segment.lower().replace("-", "_") in _PRINCIPAL_COLLECTIONS


#: Owner fields that say whose object it is, not merely who wrote it.
_HOLDER_KEYS: Final = frozenset(
    {
        "user_id",
        "userid",
        "owner_id",
        "ownerid",
        "owner",
        "account_id",
        "customer_id",
        "member_id",
    }
)
#: Listed objects per user that an owner field has to agree on.
_MIN_LISTED: Final = 2


def _owner_values(item: Any, keys: frozenset[str]) -> dict[str, tuple[str, str]]:
    """The owner fields of one object, top level only."""
    out: dict[str, tuple[str, str]] = {}
    if isinstance(item, dict):
        for key, value in islice(item.items(), MAX_KEYS):
            name = _snake(str(key)[:100])
            if name in keys and (canon := _canon(value)) is not None:
                out.setdefault(name, canon)
    return out


def _owner_field(found: OwnObject) -> str | None:
    """An owner field that is the same on all objects listed to the first user,
    and different on all those listed to the second."""
    ours, theirs = (
        [_owner_values(i, _HOLDER_KEYS) for i in side] for side in found.listed
    )
    if len(ours) < _MIN_LISTED or len(theirs) < _MIN_LISTED:
        return None
    for key, value in ours[0].items():
        others = [item.get(key) for item in theirs]
        if (
            all(item.get(key) == value for item in ours)
            and None not in others
            and value not in others
        ):
            return key
    return None


@dataclass
class _Users:
    """What the scan knows about its two users."""

    mine: _Markers
    theirs: _Markers
    #: The API gave the second user something that needs a login.
    other_works: bool = False
    #: Both sign in to the same account.
    same: bool = False


async def _reads_same(
    ctx: CheckContext, own: Exchange, unsafe: bool
) -> Callable[[Exchange], bool]:
    """Compares other answers with ``own``, without what changes on every read.

    A request id or a timestamp makes two answers for a small object look less
    similar than they are. A second read as the same user shows which members
    those are; the rest has to be in the other answer too.
    """
    again = None if unsafe else await ctx.send(own.spec)
    first = _leaf_set(own)
    stable = (
        first & _leaf_set(again) if again is not None and is_success(again) else set()
    )

    def same(other: Exchange) -> bool:
        return bool(stable) and stable <= _leaf_set(other)

    return same if stable and stable != first else lambda _other: False


def _leaf_set(exchange: Exchange) -> set[tuple[str, str]]:
    data = _parse_json(response_text(exchange))
    return {(key, repr(value)[:200]) for key, value in _leaves(data)}


def _transient(status: int | None) -> bool:
    return status is None or status >= 500 or status in (408, 425, 429)


async def _refusal(
    ctx: CheckContext,
    answer: Exchange,
    replay: RequestSpec,
    secondary: str,
    unsafe: bool,
    works: bool,
) -> _Verdict:
    """Whether the second user was refused the object, or could not even ask.

    A 5xx, a 429 or no answer says nothing. Nor does any other refusal when the
    second user's credentials work nowhere: expired ones are refused everywhere.
    """
    status = response_status(answer)
    if _transient(status) and not unsafe:
        answer = await ctx.send(replay)
        status = response_status(answer)
        if is_success(answer):
            return _Verdict(
                "unclear", why=f"the API did not answer {secondary!r} reliably"
            )
    if _transient(status):
        shown = f"HTTP {status}" if status is not None else "no answer"
        return _Verdict("unclear", why=f"the request as {secondary!r} got {shown}")
    if not works and not await second_user_refused(ctx, secondary, status):
        return _Verdict(
            "unclear",
            why=(
                f"the API answered {secondary!r} with HTTP {status}, and the scan saw no "
                "operation that accepts their credentials. Check that they still work"
            ),
        )
    return _Verdict("safe")


async def second_user_refused(
    ctx: CheckContext, identity: str, status: int | None
) -> bool:
    """Whether ``status`` means "not yours" rather than "I don't know you"."""
    works = await _credentials_work(ctx, identity)
    # With nothing to compare, only an answer about the object itself counts.
    return works if works is not None else status in (403, 404, 410)


async def _credentials_work(ctx: CheckContext, identity: str) -> bool | None:
    """Whether the API accepts ``identity`` anywhere (``None``: nothing to ask)."""
    keys = [e.key for e in _self_endpoints(ctx)[:2]]
    keys += [
        e.key
        for e in ctx.surface.endpoints
        if e.method == "GET" and e.requires_auth and "{" not in e.path
    ]
    asked = False
    for key in list(dict.fromkeys(keys))[:4]:
        own = ctx.baseline(key)
        if own is None or not is_success(own) or own.spec.identity is None:
            continue
        reply = await ctx.send(with_identity(own.spec, identity))
        if is_success(reply):
            return True
        asked = asked or not _transient(response_status(reply))
    return False if asked else None


class BolaCheck(ActiveCheck):
    id = "bola"
    name = "Broken Object Level Authorization"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return point is None and self._object_point(endpoint, profile) is not None

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = self._object_point(endpoint, profile)
        if point is None:
            return []
        if self._id_point(endpoint, profile) is None and not _expects_answer(
            endpoint, point, ctx
        ):
            return []  # declared public, and not named like an id: /articles/{slug}
        if _declared_shared(endpoint, ctx):
            ctx.note("bola: not tested (auth.shared says every user may read it)")
            return []
        base = case.base_request
        unsafe = base.method.upper() not in SAFE_METHODS
        secondary = ctx.secondary_identity()
        if unsafe and not ctx.config.safety.destructive_mode:
            # Non-destructive mode is a hard promise: replaying a write (as
            # another user or on a neighbouring id) would modify objects the
            # scanner does not own.
            ctx.log.debug(
                "bola: %s skipped (state-changing method, non-destructive mode)",
                endpoint.key,
            )
            if secondary is not None:
                _no_answer(ctx, BOLA_SAFE_MODE, blocking=False)
            return []
        if base.identity is None or base.identity not in ctx.identities:
            # An unauthenticated baseline has no owner whose object could leak.
            if endpoint.requires_auth:
                _no_answer(ctx, BOLA_NO_USER, blocking=False)
            return []
        baseline = ctx.baseline(case.endpoint_key)
        usable = baseline is not None and _shows_object(baseline)
        if secondary is not None and secondary != base.identity:
            return await self._two_users(
                case,
                endpoint,
                profile,
                ctx,
                point,
                baseline if usable else None,
                secondary,
                unsafe,
            )

        if secondary is None:
            _no_answer(ctx, BOLA_ONE_USER, blocking=False)
        id_point = self._id_point(endpoint, profile)
        if id_point is None or unsafe or not usable or baseline is None:
            return []  # neighbours are never touched with a state-changing method
        return await self._adjacent(case, endpoint, profile, ctx, id_point, baseline)

    # ----------------------------------------------------------- cross-user

    async def _two_users(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        point: InjectionPoint,
        baseline: Exchange | None,
        secondary: str,
        unsafe: bool,
    ) -> list[Finding]:
        """Read an object of the first user as the second one.

        The object of the baseline request (the example id of the description)
        comes first. When it does not exist, or nothing shows that it belongs
        to the first user, the check looks for one that does
        (:func:`find_own_objects`). Without an answer it says so: "no finding"
        would read as a pass.
        """
        base = case.base_request
        mine = base.identity or "default"
        identities = ctx.config.auth.identities
        blocking = not unsafe and _expects_answer(endpoint, point, ctx)
        if mine in identities and identities.get(secondary) == identities[mine]:
            _no_answer(
                ctx,
                f"{secondary!r} has the same credentials as {mine!r}",
                blocking=blocking,
            )
            return []

        users = await _identity_markers(ctx, mine, secondary)
        if users.same:
            _no_answer(
                ctx,
                f"{secondary!r} signs in to the same account as {mine!r}",
                blocking=blocking,
            )
            return []

        # Objects that both users can read without a proof of whose they are, by
        # URL. What a page says about the same object can still settle a doubt.
        doubts: dict[str, _Verdict] = {}
        shared = False
        if baseline is not None:
            verdict = await self._cross_user(
                endpoint, profile, ctx, point, baseline, secondary, unsafe, users
            )
            if verdict.kind == "broken" and verdict.finding is not None:
                return [verdict.finding]
            if verdict.kind == "safe":
                return []
            doubts[_address(base)] = verdict

        if unsafe:  # other objects are never touched with a state-changing method
            looked = "a write is only tried on the example id"
            objects: list[OwnObject] = []
        else:
            objects, looked = await self._own_objects(
                endpoint, base, ctx, point, secondary, users.mine
            )
        for candidate in objects:
            address = _address(candidate.request)
            if address in doubts and not candidate.documents:
                continue  # the same object again, with nothing new known about it
            own = await ctx.send(candidate.request)
            if not _shows_object(own):
                looked = (
                    f"{candidate.source}, but reading it as {mine!r} answered "
                    f"HTTP {response_status(own) or 'nothing'}"
                    if not is_success(own)
                    else f"{candidate.source}, but reading it returned nothing to compare"
                )
                continue
            verdict = await self._cross_user(
                endpoint,
                profile,
                ctx,
                point,
                own,
                secondary,
                unsafe,
                users,
                candidate,
            )
            if verdict.kind == "broken" and verdict.finding is not None:
                return [verdict.finding]
            doubts.pop(address, None)
            if verdict.kind == "shared":
                shared = True
            elif verdict.kind == "unclear":
                doubts[address] = verdict
            elif not any(d.owned for d in doubts.values()):
                return []  # the API does check who asks
        if doubts:
            best = next(
                (d for d in doubts.values() if d.finding), next(iter(doubts.values()))
            )
            _no_answer(ctx, best.why, outcome="unclear", blocking=blocking)
            return [best.finding] if best.finding is not None else []
        if shared:
            ctx.note(
                "bola: the API lists the same objects to both users, so they are shared"
            )
        else:
            _no_answer(
                ctx,
                f"the scan found no object of {mine!r} to test with ({looked}). Give the "
                "spec an example id that belongs to that user",
                blocking=blocking,
            )
        return []

    async def _own_objects(
        self,
        endpoint: Endpoint,
        base: RequestSpec,
        ctx: CheckContext,
        point: InjectionPoint,
        secondary: str,
        mine: _Markers,
    ) -> tuple[list[OwnObject], str]:
        if point.location == ParamLocation.PATH:
            return await find_own_objects(
                ctx,
                endpoint,
                base,
                secondary,
                own_id=mine.own_id,
                is_principal=_is_principal,
            )
        own = mine.own_id(point.name, point.name)
        if own is None or _snake(point.name) not in _OWNER_KEYS:
            return [], f"nothing says which {point.name!r} belongs to that user"
        found = OwnObject(
            request=_with_id(base, point, own),
            source=f"it is the id of {base.identity!r}",
        )
        return [found], ""

    async def _cross_user(
        self,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        point: InjectionPoint,
        baseline: Exchange,
        secondary: str,
        unsafe: bool,
        users: _Users,
        found: OwnObject | None = None,
    ) -> _Verdict:
        """Judge one object: ``baseline`` is the first user's answer for it."""
        base = baseline.spec
        mine = base.identity or "default"
        base_body = response_text(baseline)
        replay = mark_write(with_identity(base, secondary), unsafe)
        other = await ctx.send(replay)
        if not is_success(other):
            return await _refusal(
                ctx, other, replay, secondary, unsafe, users.other_works
            )
        sim = similarity(response_text(other), base_body)
        reads_same: Callable[[Exchange], bool] = lambda _other: False  # noqa: E731
        if sim < _SAME_OBJECT:
            reads_same = await _reads_same(ctx, baseline, unsafe)
            if not reads_same(other):
                # user_b gets its own / a different object: authorization holds
                return _Verdict("safe")
            sim = 1.0

        public, anon = await anonymous_control(ctx, base, base_body, unsafe)
        if anon is not None and is_success(anon) and reads_same(anon):
            public = True
        owner = self._ownership(endpoint, base, base_body, users, point, mine, found)
        if public is True:
            return await self._public(
                endpoint, profile, ctx, baseline, anon, owner, found, mine
            )
        anon_note = (
            f"an anonymous request was refused (HTTP {response_status(anon)})"
            if public is False
            else "the anonymous control request was inconclusive"
        )
        if found is not None and found.listed_to_other:
            documents = [_parse_json(base_body), *found.documents]
            someones = not users.mine and any(
                _owner_values(d, _HOLDER_KEYS) for d in documents
            )
            if owner is None and not someones:
                return _Verdict("shared")
            whose = (
                f"an object of {mine!r} ({owner})"
                if owner
                else "an object with an owner"
            )
            return _Verdict(
                "unclear",
                why=(
                    f"{secondary!r} can read {whose}, but the API "
                    "also lists it to them. Either it is shared on purpose (then add the "
                    "operation to auth.shared), or the list shows too much"
                ),
                owned=True,
            )
        origin = f" The scan found the object itself: {found.source}." if found else ""
        if owner is not None and public is False:
            return _Verdict(
                "broken",
                make_finding(
                    rule_id="bola.cross_user",
                    title="Broken object level authorization (cross-user access)",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    description=(
                        f"Identity {secondary!r} fetched an object that belongs to the default identity "
                        f"({owner}) via {point.display_name!r} and received the same response "
                        f"(similarity {sim:.2f}), while {anon_note}. Object-level authorization is "
                        f"not enforced.{origin}"
                    ),
                    evidence=Evidence(
                        summary=f"{secondary!r} read another user's object unchanged.",
                        matched=[
                            f"cross-user similarity {sim:.2f}",
                            f"ownership: {owner}",
                        ],
                        exchanges=[other],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=point,
                ),
            )
        doubt = make_finding(
            rule_id="bola.cross_user",
            title="Possible broken object level authorization (cross-user access)",
            severity=Severity.MEDIUM,
            confidence=Confidence.TENTATIVE,
            description=(
                f"Identity {secondary!r} received the same response as the default identity for the "
                f"object addressed by {point.display_name!r} (similarity {sim:.2f}); {anon_note}. "
                + (
                    f"The object appears to belong to the default identity ({owner}), but "
                    "the anonymous control could not confirm it is private. "
                    if owner is not None
                    else "The scanner found no evidence that the object belongs to the default "
                    "identity, so this may be data every authenticated user may read (e.g. a "
                    "shared catalogue). "
                )
                + f"Verify that this object should be visible to other users.{origin}"
            ),
            evidence=Evidence(
                summary=f"{secondary!r} received the default identity's response for this object.",
                matched=[f"cross-user similarity {sim:.2f}"],
                exchanges=[other],
                baseline=baseline,
            ),
            method=endpoint.method,
            path=endpoint.path,
            profile=profile,
            point=point,
        )
        return _Verdict(
            "unclear",
            doubt,
            why=(
                f"{secondary!r} can read the same object as {mine!r}, and nothing shows "
                "whose it is (a GET /me operation would). If every user may read it, add the "
                "operation to auth.shared"
                if owner is None
                else f"{secondary!r} can read an object of {mine!r} ({owner}), but the "
                "request without credentials got no clear answer"
            ),
            owned=owner is not None,
        )

    @staticmethod
    async def _public(
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        baseline: Exchange,
        anonymous: Exchange | None,
        owner: str | None,
        found: OwnObject | None,
        mine: str,
    ) -> _Verdict:
        """The object is served without credentials.

        For the example id that is public data, or a missing login check that
        ``auth_missing`` reports from the same answer. An object that the scan
        found itself is new to ``auth_missing``.
        """
        if found is None:
            return _Verdict("safe")
        if owner is not None and endpoint.requires_auth and anonymous is not None:
            return _Verdict(
                "broken",
                make_finding(
                    rule_id="auth.missing",
                    title="Missing authentication on a protected endpoint",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    description=(
                        "The endpoint is declared as requiring authentication, but it served an "
                        f"object of {mine!r} ({owner}) to a request without any credentials. "
                        f"The scan found the object itself: {found.source}."
                    ),
                    evidence=Evidence(
                        summary="An anonymous request read a user's object.",
                        matched=[
                            f"unauthenticated HTTP {response_status(anonymous)}",
                            f"ownership: {owner}",
                        ],
                        exchanges=[anonymous],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    cwe=["CWE-306"],
                ),
            )
        if owner is None and found.page is not None:
            page = await ctx.send(without_auth(found.page))
            if is_success(page):
                return _Verdict("safe")  # anyone may list the objects, and read them
        return _Verdict(
            "unclear",
            why=(
                "anyone can read the object without signing in, although "
                + (
                    f"it belongs to {mine!r} ({owner})"
                    if owner is not None
                    else "nobody can list it without signing in"
                )
            ),
            owned=True,
        )

    @staticmethod
    def _ownership(
        endpoint: Endpoint,
        base: RequestSpec,
        base_body: str,
        users: _Users,
        point: InjectionPoint,
        owner_name: str,
        found: OwnObject | None,
    ) -> str | None:
        """Why the object belongs to the first user, or ``None`` if unproven."""
        mine, theirs = users.mine, users.theirs
        principal_item = _principal_collection(endpoint.path, point)
        documents = [_parse_json(base_body), *(found.documents if found else ())]
        reason: str | None = None
        for key, value in (leaf for d in documents for leaf in _leaves(d)):
            canon = _canon(value)
            if canon is None:
                continue
            kind, text = canon
            if kind == "str":
                if text in theirs.strings:
                    return None  # the object also names the other identity: shared, not owned
                if reason is None and text in mine.strings:
                    reason = f"its {key!r} field matches the default identity"
            else:
                owner_key = key in _OWNER_KEYS or (key == "id" and principal_item)
                if owner_key and text in theirs.numbers:
                    return None
                if reason is None and owner_key and text in mine.numbers:
                    reason = f"its {key!r} field is the default identity's id"
        if reason is not None:
            return reason
        value = (
            base.path_params.get(point.name)
            if point.location == ParamLocation.PATH
            else None
        )
        if value is None:
            value = next((v for k, v in base.query if k == point.name), None)
        canon = _canon(value)
        if canon is not None:
            kind, text = canon
            names_owner = principal_item or (
                point.location == ParamLocation.QUERY
                and _snake(point.name) in _OWNER_KEYS
            )
            if kind == "str" and text in mine.strings:
                return (
                    f"the {point.display_name!r} in the URL is the default identity's"
                )
            if kind == "num" and names_owner and text in mine.numbers:
                return f"the {point.display_name!r} in the URL is the default identity's id"
        if found is not None:
            if found.created and found.listed_to_other is False:
                return f"{found.source}, and the API does not list it to the other user"
            key_name = None if mine else _owner_field(found)
            if key_name is not None:
                return (
                    f"its {key_name!r} field has the value that every object listed to "
                    f"{owner_name!r} has, and none listed to the other user"
                )
        return None

    # ------------------------------------------------------------- adjacent

    async def _adjacent(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        id_point: InjectionPoint,
        baseline: Exchange,
    ) -> list[Finding]:
        base = case.base_request
        base_body = response_text(baseline)
        current = self._current_id(base, id_point)
        if current is None:
            return []
        base_json = _parse_json(base_body)
        distinct: list[Exchange] = []
        for delta in (-1, 1):
            neighbour = current + delta
            if neighbour < 0:
                continue
            spec = _with_id(base, id_point, str(neighbour))
            ex = await ctx.send(spec)
            text = response_text(ex)
            if (
                not is_success(ex) or not text.strip()
            ):  # a 404/403 for a neighbour is correct
                continue
            if similarity(text, base_body) >= 0.98:
                continue  # the same representation: the id is ignored or a soft error
            if not _same_object_type(base_json, _parse_json(text)):
                continue  # a soft "not found" / error body served with 2xx
            public, _anon = await anonymous_control(ctx, spec, text, False)
            if public is True:
                continue  # anyone may read the neighbour: public data
            distinct.append(ex)
        if not distinct:
            return []
        return [
            make_finding(
                rule_id="bola.enumeration",
                title="Possible object enumeration (BOLA)",
                severity=Severity.MEDIUM,
                confidence=Confidence.TENTATIVE,
                description=(
                    f"Adjacent values of {id_point.display_name!r} returned distinct objects of the same "
                    "kind to the default identity, and they are not served anonymously. Without a "
                    "second identity, ownership cannot be proven; verify that access to these objects "
                    "is authorised (configure a second identity, e.g. user_b, for a firm result)."
                ),
                evidence=Evidence(
                    summary="Adjacent ids return distinct objects.",
                    matched=[
                        f"neighbour HTTP {e.response.status if e.response else '?'}"
                        for e in distinct
                    ],
                    exchanges=distinct,
                    baseline=baseline,
                ),
                method=endpoint.method,
                path=endpoint.path,
                profile=profile,
                point=id_point,
            )
        ]

    # -------------------------------------------------------------- helpers

    @classmethod
    def _object_point(
        cls, endpoint: Endpoint, profile: AttackProfile
    ) -> InjectionPoint | None:
        """The parameter that addresses the object.

        An id-like path/query parameter (profile ``id_field_patterns``) first.
        Otherwise the last path
        parameter (``/users/{username}``, ``/orders/{orderNumber}``): the
        cross-user test needs no numeric id. Single-identity enumeration still
        requires an id-like parameter (see :meth:`run`).
        """
        id_point = cls._id_point(endpoint, profile)
        if id_point is not None:
            return id_point
        declared = {p.name: p for p in endpoint.params_in(ParamLocation.PATH)}
        for name in reversed(_PLACEHOLDER.findall(endpoint.path)):
            param = declared.get(name)
            return InjectionPoint(
                location=ParamLocation.PATH,
                name=name,
                json_type=param.type if param is not None else "string",
            )
        return None

    @staticmethod
    def _id_point(endpoint: Endpoint, profile: AttackProfile) -> InjectionPoint | None:
        patterns = tuple(profile.options.get("id_field_patterns", _DEFAULT_ID_PATTERNS))
        for location in (ParamLocation.PATH, ParamLocation.QUERY):
            for param in endpoint.params_in(location):
                norm = "_".join(name_tokens(param.name)) or param.name.lower()
                if any(
                    fnmatchcase(norm, p.lower())
                    or fnmatchcase(param.name.lower(), p.lower())
                    for p in patterns
                ):
                    return InjectionPoint(
                        location=location, name=param.name, json_type=param.type
                    )
        return None

    @staticmethod
    def _current_id(request: RequestSpec, point: InjectionPoint) -> int | None:
        if point.location == ParamLocation.PATH:
            raw = request.path_params.get(point.name, "")
        else:
            raw = next((v for k, v in request.query if k == point.name), "")
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None


async def anonymous_control(
    ctx: CheckContext, spec: RequestSpec, auth_body: str, unsafe: bool
) -> tuple[bool | None, Exchange | None]:
    """Fetch ``spec`` without credentials.

    Returns ``(True, ex)`` when the same object is served anonymously (public),
    ``(False, ex)`` when access is refused or a different body is served, and
    ``(None, ex)`` when the control is inconclusive (429 / 5xx / network error,
    after one retry) — noise never counts as proof either way.
    """
    anon: Exchange | None = None
    for _attempt in range(2):
        anon = await ctx.send(mark_write(without_auth(spec), unsafe))
        status = response_status(anon)
        if is_success(anon):
            return similarity(response_text(anon), auth_body) >= _SAME_OBJECT, anon
        if status is not None and 400 <= status < 500 and status not in (408, 425, 429):
            return False, anon
    return None, anon


async def _identity_markers(ctx: CheckContext, mine: str, other: str) -> _Users:
    """Values that identify ``mine`` and ``other`` (and differ between them).

    Sources: the (unverified) claims of JWT credentials, non-secret configured
    identity fields (basic/login usernames, client ids), and the responses of
    "who am I" endpoints of the surface (``GET /me``, ``/userinfo``…) fetched
    as each identity. Only identity-ish keys are used (``id``, ``username``,
    ``email``, ``sub``…), never roles or other attributes.
    """
    users = _Users(_Markers(), _Markers())
    a, b = users.mine, users.theirs

    def compare(first: dict[str, Any], second: dict[str, Any]) -> None:
        for key in first.keys() & second.keys():
            ca, cb = _canon(first[key]), _canon(second[key])
            if ca is not None and cb is not None and ca != cb:
                a.add(key, first[key])
                b.add(key, second[key])

    same_account = False

    compare(
        _identity_fields(jwt_claims(await ctx.identity_token(mine)), max_depth=1),
        _identity_fields(jwt_claims(await ctx.identity_token(other)), max_depth=1),
    )
    compare(_config_fields(ctx, mine), _config_fields(ctx, other))
    for endpoint in _self_endpoints(ctx)[:2]:
        try:
            request = build_baseline_request(endpoint, surface=ctx.surface)
        except Exception:  # noqa: BLE001 - an odd schema must not break the check
            continue
        own = ctx.baseline(endpoint.key) if mine == "default" else None
        if own is None or not is_success(own):
            own = await ctx.send(with_identity(request, mine))
        theirs = await ctx.send(with_identity(request, other))
        if not (is_success(own) and is_success(theirs)):
            continue
        users.other_works = True
        first = _identity_fields(_parse_json(response_text(own)))
        second = _identity_fields(_parse_json(response_text(theirs)))
        compare(first, second)
        same_account = same_account or any(
            key in first and first[key] == second.get(key) for key in _ACCOUNT_KEYS
        )
    # A value both identities share is not identifying.
    shared_s, shared_n = a.strings & b.strings, a.numbers & b.numbers
    a.strings -= shared_s
    b.strings -= shared_s
    a.numbers -= shared_n
    b.numbers -= shared_n
    users.same = same_account and not a
    return users


def _self_endpoints(ctx: CheckContext) -> list[Endpoint]:
    """Parameterless ``GET`` endpoints that describe the caller (``/me``, ``/userinfo``…)."""
    ranked: list[tuple[int, Endpoint]] = []
    for endpoint in ctx.surface.endpoints:
        if (
            endpoint.method != "GET"
            or "{" in endpoint.path
            or endpoint.graphql is not None
        ):
            continue
        if any(p.required for p in endpoint.parameters):
            continue
        segments = [s for s in endpoint.path.lower().split("/") if s]
        if not segments:
            continue
        last = segments[-1].replace("-", "_")
        if last in _SELF_SEGMENTS:
            ranked.append((_SELF_SEGMENTS.index(last), endpoint))
    ranked.sort(key=lambda item: item[0])
    return [endpoint for _, endpoint in ranked if may_read(endpoint, ctx.config)]


def _principal_collection(path: str, point: InjectionPoint) -> bool:
    """Whether the object addressed by ``point`` is itself a principal (``/users/{id}``)."""
    if point.location != ParamLocation.PATH:
        return False
    segments = [s for s in path.split("/") if s]
    for index, segment in enumerate(segments):
        if segment == "{" + point.name + "}" and index > 0:
            previous = segments[index - 1].lower().replace("-", "_")
            return previous in _PRINCIPAL_COLLECTIONS
    return False


def _same_object_type(base: Any, other: Any) -> bool:
    """Whether two JSON documents look like the same kind of object.

    Two objects must share at least half of the baseline's top-level keys (a
    ``{"error": "not found"}`` served with 200 is not a neighbour object).
    Non-object documents are compared by type only.
    """
    if isinstance(base, dict) and isinstance(other, dict):
        if not base:
            return bool(other)
        shared = len(base.keys() & other.keys())
        return shared * 2 >= len(base)
    if base is None or other is None:
        return True  # not JSON: the similarity test already applied
    return type(base) is type(other)


# -------------------------------------------------------------- mass assignment

#: Parent keys whose subtree reports *rejected* input (an error echo is not acceptance).
_REJECTION_KEYS: Final = frozenset(
    {
        "error",
        "errors",
        "detail",
        "details",
        "rejected",
        "rejected_fields",
        "invalid",
        "invalid_fields",
        "invalid_params",
        "unknown",
        "unknown_fields",
        "unexpected",
        "unexpected_fields",
        "unrecognized",
        "unrecognized_fields",
        "not_allowed",
        "disallowed",
        "forbidden",
        "forbidden_fields",
        "ignored",
        "ignored_fields",
        "extra",
        "extra_fields",
        "unsupported",
        "violations",
        "validation",
        "validation_errors",
        "warnings",
        "problems",
    }
)
#: Name tokens of request fields that are usually unique per object.
_UNIQUE_TOKENS: Final = frozenset(
    {"email", "mail", "username", "login", "handle", "nickname", "slug", "sku"}
)
_UNIQUE_NAMES: Final = frozenset(
    {"name", "user_name", "display_name", "screen_name", "account_name"}
)


class MassAssignmentCheck(ActiveCheck):
    id = "mass_assignment"
    name = "Mass Assignment"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        if point is not None:
            return False
        methods = profile.targets.methods or ["POST", "PUT", "PATCH"]
        if endpoint.method not in methods:
            return False
        body = endpoint.request_body
        return body is not None and body.is_json

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        base = case.base_request
        if not isinstance(base.body, JsonBody) or not isinstance(base.body.value, dict):
            return []
        body: dict[str, Any] = base.body.value
        if base.destructive and not ctx.config.safety.destructive_mode:
            return []
        privileged: dict[str, Any] = dict(profile.options.get("privileged_fields", {}))
        schema = endpoint.request_body.json_schema if endpoint.request_body else {}
        declared = {k.lower() for k in object_properties(schema)}
        candidates = {k: v for k, v in privileged.items() if k.lower() not in declared}
        if not candidates:
            return []

        baseline = ctx.baseline(case.endpoint_key)
        base_json = _parse_json(response_text(baseline))
        update = _is_update(endpoint)
        if update and not ctx.config.safety.destructive_mode:
            # Safe mode: never grant privileges on an object the scan did not
            # create (a real account, say): update an object of our own.
            own = await _own_object(ctx, endpoint, base, ctx.canary(case, 1))
            if own is None:
                ctx.note(MASS_ASSIGNMENT_SAFE_SKIP)
                return []
            base = own
        # For an update, the object's state before the attack is the reference.
        before_spec = _item_read_spec(ctx, endpoint, base, None) if update else None
        before = await ctx.send(before_spec) if before_spec is not None else None

        attack_spec = base.model_copy(deep=True)
        # A create that reuses the baseline's unique values (email, username…)
        # would just get "409 already exists": give it fresh ones.
        merged = _uniquified(body, schema, ctx.canary(case))
        merged.update(candidates)
        attack_spec.body = JsonBody(value=merged)
        attack = await ctx.send(attack_spec)
        if attack.response is None or not is_success(attack):
            return []  # the server rejected the request: nothing was assigned
        attack_json = _parse_json(attack.response.body)
        reflected = [
            name
            for name, value in candidates.items()
            if _json_has(attack_json, name, value)
            and not _json_has(base_json, name, value)
        ]
        if reflected:
            return [
                self._finding(
                    endpoint,
                    profile,
                    rule="mass_assignment.reflected",
                    fields=reflected,
                    candidates=candidates,
                    how="accepted and reflected in the response",
                    exchanges=[attack],
                    baseline=baseline,
                )
            ]

        # Read-back: was a privileged value persisted although not echoed?
        after_spec = _item_read_spec(ctx, endpoint, base, None if update else attack)
        if after_spec is None:
            return []
        if update:
            reference = before if is_success(before) else None
        else:
            ref_spec = (
                _item_read_spec(ctx, endpoint, base, baseline)
                if baseline is not None
                else None
            )
            if ref_spec is None or _same_target(ref_spec, after_spec):
                return []  # no independent baseline object to compare with
            reference = await ctx.send(ref_spec)
        if reference is None or not is_success(reference):
            return []
        after = await ctx.send(after_spec)
        if not is_success(after):
            return []
        after_json = _parse_json(response_text(after))
        ref_json = _parse_json(response_text(reference))
        if after_json is None or ref_json is None:
            return []
        persisted = [
            name
            for name, value in candidates.items()
            if _json_has(after_json, name, value)
            and not _json_has(ref_json, name, value)
        ]
        if not persisted:
            return []
        return [
            self._finding(
                endpoint,
                profile,
                rule="mass_assignment.persisted",
                fields=persisted,
                candidates=candidates,
                how="accepted and persisted (read back with a GET)",
                exchanges=[attack, after],
                baseline=reference,
            )
        ]

    @staticmethod
    def _finding(
        endpoint: Endpoint,
        profile: AttackProfile,
        *,
        rule: str,
        fields: list[str],
        candidates: dict[str, Any],
        how: str,
        exchanges: list[Exchange],
        baseline: Exchange | None,
    ) -> Finding:
        return make_finding(
            rule_id=rule,
            title="Mass assignment of privileged fields",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description=(
                "Privileged fields that are not part of the declared request schema "
                f"({', '.join(fields)}) were {how}, allowing a client to set "
                "server-controlled properties."
            ),
            evidence=Evidence(
                summary=f"Privileged field(s) {', '.join(fields)} {how}.",
                matched=fields,
                exchanges=exchanges,
                baseline=baseline,
            ),
            method=endpoint.method,
            path=endpoint.path,
            profile=profile,
            payload=json.dumps({k: candidates[k] for k in fields}),
        )


def _is_update(endpoint: Endpoint) -> bool:
    """PUT/PATCH, or a POST addressed to an existing object (``POST /items/{id}``)."""
    if endpoint.method in ("PUT", "PATCH"):
        return True
    segments = [s for s in endpoint.path.split("/") if s]
    return bool(segments) and bool(_PLACEHOLDER.fullmatch(segments[-1]))


def _object_param(path: str) -> tuple[str, str] | None:
    """``(collection path, id parameter)`` of the object ``path`` addresses.

    The object is named by the last ``{param}`` segment: ``/things/{id}`` and
    ``/things/{id}/settings`` → ``("/things", "id")``.
    """
    segments = path.rstrip("/").split("/")
    for index in range(len(segments) - 1, 0, -1):
        match = _PLACEHOLDER.fullmatch(segments[index])
        if match is not None:
            return "/".join(segments[:index]) or "/", match.group(1)
    return None


async def _own_object(
    ctx: CheckContext, endpoint: Endpoint, base: RequestSpec, tag: str
) -> RequestSpec | None:
    """``base`` retargeted at a new object created for the test (``None`` if impossible).

    The object is created with the benign request of the collection's
    ``POST`` (``POST /things`` for ``PATCH /things/{id}``; unique-looking
    fields get fresh values), as the same identity, and its id is read from
    the create response.
    """
    found = _object_param(endpoint.path)
    if found is None:
        return None
    collection, param = found
    create = next(
        (
            e
            for e in ctx.surface.endpoints
            if e.method == "POST"
            and e.graphql is None
            and e.mcp is None
            and e.base_path == endpoint.base_path
            and (e.path.rstrip("/") or "/") == collection
        ),
        None,
    )
    if create is None:
        return None
    try:
        spec = build_baseline_request(
            create, surface=ctx.surface, path_values=base.path_params
        )
    except Exception:  # noqa: BLE001 - an odd schema must not break the check
        return None
    if spec.destructive:
        return None
    if isinstance(spec.body, JsonBody) and isinstance(spec.body.value, dict):
        schema = create.request_body.json_schema if create.request_body else {}
        spec.body = JsonBody(value=_uniquified(spec.body.value, schema, tag))
    spec.identity = base.identity
    spec.tags = {**spec.tags, "endpoint": create.key, "step": "create own object"}
    created = await ctx.send(spec)
    if not is_success(created):
        return None
    new_id = _created_id(_parse_json(response_text(created)))
    if new_id is None:
        return None
    own = base.model_copy(deep=True)
    own.path_params[param] = new_id
    return own


def _same_target(a: RequestSpec, b: RequestSpec) -> bool:
    return a.path == b.path and a.path_params == b.path_params and a.query == b.query


def _item_read_spec(
    ctx: CheckContext, endpoint: Endpoint, base: RequestSpec, created: Exchange | None
) -> RequestSpec | None:
    """A safe ``GET`` that reads back an object written through ``endpoint``.

    * ``created`` given (a create response): its ``Location`` header when it
      stays on the target's origin, else the item ``GET`` of the surface
      (``POST /users`` → ``GET /users/{id}``) with the id from the response;
    * ``created`` is ``None`` (an update): the ``GET`` with the same path and
      path parameters as ``base``.
    """
    if created is not None:
        location = _location_url(ctx, created)
        if location is not None:
            return RequestSpec(
                method="GET",
                path=location,
                identity=base.identity,
                tags=dict(base.tags),
            )
    item, param = _item_endpoint(ctx, endpoint, update=created is None)
    if item is None:
        return None
    values = dict(base.path_params)
    if created is not None:
        if param is None:
            return None
        new_id = _created_id(_parse_json(response_text(created)))
        if new_id is None:
            return None
        values[param] = new_id
    try:
        spec = build_baseline_request(item, surface=ctx.surface, path_values=values)
    except Exception:  # noqa: BLE001 - an odd schema must not break the check
        return None
    spec.identity = base.identity
    return spec


def _item_endpoint(
    ctx: CheckContext, endpoint: Endpoint, *, update: bool
) -> tuple[Endpoint | None, str | None]:
    """The ``GET`` endpoint that reads the object (and the new id's parameter for creates)."""
    for candidate in ctx.surface.endpoints:
        if candidate.method != "GET" or candidate.base_path != endpoint.base_path:
            continue
        if update:
            if candidate.path == endpoint.path:
                return candidate, None
            continue
        prefix = endpoint.path.rstrip("/") + "/"
        if candidate.path.startswith(prefix):
            rest = candidate.path[len(prefix) :]
            match = _PLACEHOLDER.fullmatch(rest)
            if match is not None:
                return candidate, match.group(1)
    return None, None


def _location_url(ctx: CheckContext, exchange: Exchange) -> str | None:
    """The absolute ``Location`` of a 2xx create response, if on the target's origin."""
    response = exchange.response
    if response is None or not 200 <= response.status < 300:
        return None
    location = (
        response.header("location") or response.header("content-location") or ""
    ).strip()
    if not location or "{" in location or "}" in location or len(location) > 2048:
        return None
    base_url = (
        exchange.request.url
        if exchange.request is not None
        else ctx.config.target.base_url
    )
    absolute = urljoin(base_url, location)
    target = urlsplit(ctx.config.target.base_url)
    resolved = urlsplit(absolute)
    if (resolved.scheme, resolved.netloc) != (target.scheme, target.netloc):
        return None
    return absolute.split("#", 1)[0]


def _created_id(data: Any) -> str | None:
    """The id of a created object from its response (``{"id": 7}`` / ``{"data": {"id": 7}}``)."""
    keys = ("id", "uuid", "_id", "guid", "key", "slug")

    def pick(obj: dict[str, Any]) -> str | None:
        for key in keys:
            value = obj.get(key)
            if (
                isinstance(value, (str, int))
                and not isinstance(value, bool)
                and str(value).strip()
            ):
                return str(value)
        return None

    if not isinstance(data, dict):
        return None
    found = pick(data)
    if found is not None:
        return found
    for value in data.values():
        if isinstance(value, dict):
            found = pick(value)
            if found is not None:
                return found
    return None


def _uniquified(body: dict[str, Any], schema: Any, tag: str) -> dict[str, Any]:
    """A copy of ``body`` whose unique-looking string fields get fresh values."""
    props = object_properties(schema)
    out = dict(body)
    for key, value in body.items():
        if not isinstance(value, str):
            continue
        tokens = name_tokens(str(key))
        joined = "_".join(tokens)
        if not (set(tokens) & _UNIQUE_TOKENS or joined in _UNIQUE_NAMES):
            continue
        prop = props.get(str(key), {})
        if prop.get("enum") or prop.get("pattern") or "const" in prop:
            continue  # constrained values: keep the valid example
        fmt = str(prop.get("format") or "")
        is_email = "@" in value or fmt in ("email", "idn-email")
        if is_email:
            domain = (
                value.rsplit("@", 1)[1]
                if "@" in value and value.rsplit("@", 1)[1]
                else "example.com"
            )
            fresh = f"{tag}@{domain}"
        elif fmt == "uuid":
            fresh = str(uuid.uuid5(uuid.NAMESPACE_URL, tag))
        elif fmt:
            continue  # other formats (date, uri…): keep the valid example
        else:
            fresh = tag
        max_len = prop.get("maxLength")
        if isinstance(max_len, int) and len(fresh) > max_len:
            if is_email or max_len < 4:
                continue
            fresh = fresh[:max_len]
        min_len = prop.get("minLength")
        if isinstance(min_len, int) and len(fresh) < min_len:
            fresh = fresh + "x" * (min_len - len(fresh))
        out[key] = fresh
    return out


# --------------------------------------------------------------------- helpers


def _with_id(request: RequestSpec, point: InjectionPoint, value: str) -> RequestSpec:
    spec = request.model_copy(deep=True)
    if point.location == ParamLocation.PATH:
        spec.path_params[point.name] = value
    else:
        spec.query = [(k, value if k == point.name else v) for k, v in spec.query]
    return spec


#: Bounds for walking target-controlled JSON.
_MAX_JSON_DEPTH: Final = 32
_MAX_JSON_ITEMS: Final = 1000

_SENSITIVE_WORDS = re.compile(
    r"\b(password|passwd|secret|api[_-]?key|private[_-]?key|ssn|social.security|"
    r"credit.card|card.number|cvv|AKIA[0-9A-Z]{16}|sk_(?:live|test)_)\w*",
    re.IGNORECASE,
)


def _looks_sensitive(text: str) -> bool:
    from chaos_kitten.detection.signatures import find_secrets

    if find_secrets(text):
        return True
    return bool(_SENSITIVE_WORDS.search(text))


def _redact_secrets(exchange: Exchange) -> Exchange:
    """``exchange`` with any detected secret in its response replaced by a redacted form."""
    from chaos_kitten.detection.signatures import find_secrets

    hits = find_secrets(response_text(exchange))
    if not hits:
        return exchange
    return redact_exchange(exchange, {h.matched: h.redacted for h in hits})


def _json_has(obj: Any, key: str, value: Any, _depth: int = 0) -> bool:
    """Whether ``obj`` holds ``key: value`` outside any rejection/error subtree."""
    if _depth > _MAX_JSON_DEPTH:
        return False  # hostile nesting: never exhaust the stack
    target = _norm_key(key)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _snake(str(k)) in _REJECTION_KEYS:
                continue  # an error echo of the offending fields is not acceptance
            if _norm_key(k) == target and _value_eq(v, value):
                return True
            if _json_has(v, key, value, _depth + 1):
                return True
    elif isinstance(obj, list):
        return any(
            _json_has(item, key, value, _depth + 1) for item in obj[:_MAX_JSON_ITEMS]
        )
    return False


def _value_eq(found: Any, wanted: Any) -> bool:
    if found == wanted:
        return True
    return str(found).strip().lower() == str(wanted).strip().lower()


__all__ = [
    "SAFE_METHODS",
    "AuthMissingCheck",
    "BolaCheck",
    "MassAssignmentCheck",
    "anonymous_control",
    "mark_write",
]
