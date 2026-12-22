"""Stateful (multi-step) tests on CRUD resource chains (``scan.stateful``).

Chains are built from the surface: a collection ``POST /things`` (possibly
nested, ``POST /users/{userId}/things``) and the item endpoints
``GET/PUT/PATCH/DELETE /things/{thingId}`` plus the *dependent* operations
below an item (``POST /things/{thingId}/comments``, ``POST /things/{thingId}/approve``).
For every chain with a readable item the phase

1. creates a fresh resource (falling back to the one the baseline request
   created) and extracts its id from the create response (an id-named field
   or the ``Location`` header);
2. reads it back as its owner (``R0``) and reads a *nonexistent* id (``N0``) as
   the control every oracle compares with;
3. **cross-user access** (needs a second identity, e.g. ``user_b``): reads the
   created resource as the other user — returning the owner's object
   (similar to ``R0``, while anonymous access and the nonexistent id do not)
   is ``bola.cross_user`` (high, certain); writes a canary into it as the
   other user (``PATCH``/``PUT``) — the owner then reading the canary back is
   ``bola.cross_user`` on the update endpoint;
4. **out-of-order steps**, only where the dependency is real (the path
   parameter comes from the create step): a dependent ``POST`` (or, in
   destructive mode, ``PATCH``) sent for the nonexistent id that succeeds
   (200/201/204) without creating the parent → ``stateful.out-of-order``
   (low, firm);
5. **read-after-delete**, only in ``safety.destructive_mode``: ``DELETE`` the
   created resource, then read it twice — still served unchanged (and not
   marked deleted) while the nonexistent id is not → ``stateful.read-after-delete``
   (medium, firm). The delete also cleans up.

Safety: ``GET`` and ``POST`` are always allowed; ``PUT``/``PATCH`` only on the
resource the scan created unless destructive mode is on; ``DELETE`` only in
destructive mode and only on the scan's own resource. Plain reads are never
findings. Chains on GraphQL operations are not built.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import unquote, urlsplit

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.active.access_control import second_user_refused
from chaos_kitten.detection.base import (
    is_success,
    make_finding,
    response_status,
    response_text,
    similarity,
)
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.jsonpointer import set_pointer, split_pointer
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity, stable_id
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, JsonBody, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.requests import (
    build_baseline_request,
    injection_points,
    with_identity,
    without_auth,
)

logger = logging.getLogger(__name__)

PHASE: Final = "stateful"

#: Body similarity above which two responses show "the same object".
SAME_OBJECT: Final = 0.9
#: Statuses that prove a write was applied (202 only means "queued").
APPLIED: Final = frozenset({200, 201, 204})
#: Coverage notes kept per endpoint.
MAX_NOTES: Final = 20
#: Longest id value accepted from a create response.
MAX_ID_LENGTH: Final = 200

_TEMPLATE: Final = re.compile(r"\{([^{}/]+)\}")
_UUID: Final = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_ID_VALUE: Final = re.compile(r"^[A-Za-z0-9._~:@+=-]+$")
_WRAPPERS: Final = ("data", "result", "item", "resource", "object", "record", "payload")
_SOFT_DELETE_KEYS: Final = frozenset(
    {"deleted", "is_deleted", "deleted_at", "archived", "is_archived", "archived_at"}
)
_SOFT_DELETE_STATES: Final = frozenset(
    {"deleted", "archived", "removed", "inactive", "trashed", "disabled"}
)
_CANARY_FIELDS: Final = (
    "name",
    "title",
    "description",
    "note",
    "notes",
    "comment",
    "text",
    "label",
    "content",
    "summary",
    "body",
    "message",
)
_NOT_CANARY: Final = frozenset(
    {
        "id",
        "password",
        "email",
        "token",
        "secret",
        "url",
        "uri",
        "role",
        "status",
        "type",
    }
)

DEFAULT_BOLA_CWE: Final = ("CWE-639", "CWE-285")
DEFAULT_BOLA_OWASP: Final = (
    "API1:2023 Broken Object Level Authorization",
    "A01:2021 Broken Access Control",
)
DEFAULT_BOLA_REMEDIATION: Final = (
    "Enforce object-level authorization on every request that references an object by "
    "id: verify that the authenticated principal owns, or is explicitly allowed to access, "
    "that object before returning or modifying it."
)


# --------------------------------------------------------------------------- chains


@dataclass
class ResourceChain:
    """A collection ``POST`` and the operations on the items it creates."""

    create: Endpoint
    item_path: str
    id_param: str
    read: Endpoint | None = None
    updates: list[Endpoint] = field(default_factory=list)
    delete: Endpoint | None = None
    dependents: list[Endpoint] = field(default_factory=list)

    @property
    def collection_path(self) -> str:
        return self.create.path.rstrip("/")

    @property
    def resource(self) -> str:
        """Last literal segment of the collection path (``pets``)."""
        literal = [
            s
            for s in self.collection_path.split("/")
            if s and not _TEMPLATE.fullmatch(s)
        ]
        return literal[-1] if literal else "resource"

    @property
    def label(self) -> str:
        return f"{self.create.method} {self.create.path} → {self.item_path}"

    @property
    def reader(self) -> Endpoint:
        """The ``GET`` item endpoint (chains built with ``require_read``)."""
        if self.read is None:
            raise ValueError(f"chain {self.label} has no GET item endpoint")
        return self.read

    def owns(self, endpoint: Endpoint) -> bool:
        """Whether ``endpoint`` operates on an item of this chain (item or below)."""
        return endpoint.base_path == self.create.base_path and (
            endpoint.path == self.item_path
            or endpoint.path.startswith(self.item_path + "/")
        )


def build_chains(
    endpoints: Sequence[Endpoint], *, require_read: bool = True
) -> list[ResourceChain]:
    """CRUD chains (collection ``POST`` → item operations) among ``endpoints``.

    With ``require_read`` (the stateful tests) a chain needs a ``GET`` on the
    item path, to verify the created resource and compare responses; the race
    phase only needs the create step. GraphQL operations are ignored.
    """
    rest = [e for e in endpoints if e.graphql is None]
    chains: list[ResourceChain] = []
    for create in rest:
        if create.method != "POST":
            continue
        collection = create.path.rstrip("/")
        segments = [s for s in collection.split("/") if s]
        if not segments or _TEMPLATE.fullmatch(segments[-1]):
            continue  # POST / or POST /things/{id}: not a collection create
        prefix = collection + "/"
        items: dict[str, list[Endpoint]] = {}
        dependents: dict[str, list[Endpoint]] = {}
        for endpoint in rest:
            if endpoint.base_path != create.base_path or not endpoint.path.startswith(
                prefix
            ):
                continue
            remainder = endpoint.path[len(prefix) :].rstrip("/")
            first, _, tail = remainder.partition("/")
            match = _TEMPLATE.fullmatch(first)
            if match is None:
                continue
            name = match.group(1)
            if not tail:
                items.setdefault(name, []).append(endpoint)
            elif endpoint.method in ("POST", "PUT", "PATCH"):
                dependents.setdefault(name, []).append(endpoint)
        if not require_read:
            for name in dependents:
                items.setdefault(name, [])
        for name, group in items.items():
            read = next((e for e in group if e.method == "GET"), None)
            if read is None and require_read:
                continue
            updates = sorted(
                (e for e in group if e.method in ("PATCH", "PUT")),
                key=lambda e: 0 if e.method == "PATCH" else 1,
            )
            chains.append(
                ResourceChain(
                    create=create,
                    item_path=f"{prefix}{{{name}}}",
                    id_param=name,
                    read=read,
                    updates=updates,
                    delete=next((e for e in group if e.method == "DELETE"), None),
                    dependents=dependents.get(name, []),
                )
            )
            break  # one id parameter per collection
    return chains


def find_chain(
    chains: Sequence[ResourceChain], endpoint: Endpoint
) -> ResourceChain | None:
    """The chain whose items ``endpoint`` operates on (most specific first)."""
    owners = [c for c in chains if c.owns(endpoint) and c.create.key != endpoint.key]
    owners.sort(key=lambda c: len(c.item_path), reverse=True)
    return owners[0] if owners else None


# --------------------------------------------------------------------------- ids


def _norm(name: str) -> str:
    return "_".join(name_tokens(name)) or name.lower()


def _singular(word: str) -> str:
    lower = word.lower()
    if lower.endswith("ies") and len(lower) > 4:
        return lower[:-3] + "y"
    if lower.endswith("s") and not lower.endswith("ss") and len(lower) > 3:
        return lower[:-1]
    return lower


def _id_text(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        text = value.strip()
        if 0 < len(text) <= MAX_ID_LENGTH and _ID_VALUE.match(text):
            return text
    return None


def _parse_json(exchange: Exchange | None) -> Any:
    text = response_text(exchange)
    if not text:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def extract_id(exchange: Exchange, id_param: str, resource: str) -> str | None:
    """The id of the resource a create request returned, or ``None``.

    Looks for (in order) a field named like the path parameter (``petId`` /
    ``pet_id``), ``id``, ``<singular>_id``, ``uuid``, ``guid``, ``_id`` — at the
    top level, then inside a common wrapper (``data``, ``result``, the resource
    name …) — and finally the last segment of a ``Location`` header. Only
    exact (normalized) key names match: ``paid`` or ``valid`` never do.
    """
    wanted = [_norm(id_param), "id", f"{_singular(resource)}_id", "uuid", "guid"]
    order = list(dict.fromkeys(w for w in wanted if w))
    body = _parse_json(exchange)
    candidates: list[dict[str, Any]] = []
    if isinstance(body, dict):
        candidates.append(body)
        for key in (*_WRAPPERS, resource, _singular(resource)):
            inner = body.get(key)
            if isinstance(inner, dict):
                candidates.append(inner)
    for name in order:
        for obj in candidates:
            for key, value in obj.items():
                if _norm(str(key)) == name:
                    found = _id_text(value)
                    if found is not None:
                        return found
    response = exchange.response
    location = response.header("location") if response is not None else None
    if location:
        segment = unquote(urlsplit(location).path.rstrip("/").rsplit("/", 1)[-1])
        found = _id_text(segment)
        if found is not None and found.lower() != resource.lower():
            return found
    return None


def nonexistent_id(value: str) -> str:
    """An id of the same shape as ``value`` that should not exist."""
    if value.isdigit():
        candidate = "987654321"
        return candidate if candidate != value else "987654322"
    if _UUID.match(value):
        candidate = "00000000-0000-4000-8000-00000000c4a7"
        return (
            candidate
            if candidate.lower() != value.lower()
            else "00000000-0000-4000-8000-00000000c4a8"
        )
    return f"ck-missing-{stable_id('nonexistent', value, length=10)}"


# --------------------------------------------------------------------------- oracles


def same_object(exchange: Exchange | None, reference: Exchange | None) -> bool:
    """Whether ``exchange`` succeeded and returned (nearly) the reference object."""
    if not is_success(exchange) or not is_success(reference):
        return False
    body = response_text(exchange)
    ref = response_text(reference)
    if not body.strip() or not ref.strip():
        return False
    return similarity(body, ref) >= SAME_OBJECT


def looks_soft_deleted(exchange: Exchange | None) -> bool:
    """Whether a response marks the object as deleted / archived."""
    body = _parse_json(exchange)
    objects = [body] if isinstance(body, dict) else []
    if isinstance(body, dict):
        objects.extend(
            v for k, v in body.items() if k in _WRAPPERS and isinstance(v, dict)
        )
    for obj in objects:
        for key, value in obj.items():
            norm = _norm(str(key))
            if norm in _SOFT_DELETE_KEYS and value not in (None, False, 0, "", "false"):
                return True
            if (
                norm in ("status", "state")
                and isinstance(value, str)
                and value.lower() in _SOFT_DELETE_STATES
            ):
                return True
    return False


def _canary_point(
    spec: RequestSpec, endpoint: Endpoint, surface: ApiSurface | None
) -> InjectionPoint | None:
    """A plain string field of a JSON body to carry the write canary."""
    if not isinstance(spec.body, JsonBody):
        return None
    try:
        points = injection_points(endpoint, spec, surface=surface)
    except Exception:  # pathological body: no write test
        return None
    strings = [
        p
        for p in points
        if p.location == ParamLocation.BODY and p.json_type == "string" and p.name
    ]
    if not strings:
        return None

    def leaf(point: InjectionPoint) -> str:
        tokens = split_pointer(point.name)
        return _norm(tokens[-1]) if tokens else ""

    for wanted in _CANARY_FIELDS:
        for point in strings:
            if leaf(point) == wanted:
                return point
    for point in strings:
        name = leaf(point)
        if not any(t in _NOT_CANARY for t in name.split("_")):
            return point
    return None


# --------------------------------------------------------------------------- phase


@dataclass
class CreatedResource:
    """A resource the scan created: the create request, its answer and the new id."""

    spec: RequestSpec
    exchange: Exchange
    id: str


_Created = CreatedResource


def tag_step(
    spec: RequestSpec, endpoint: Endpoint, step: str, phase: str
) -> RequestSpec:
    """``spec`` tagged with its endpoint, phase and step (writes are never retried)."""
    tags = {**spec.tags, "endpoint": endpoint.key, "phase": phase, "step": step}
    retry = spec.retry if spec.method in ("GET", "HEAD", "OPTIONS") else False
    return spec.model_copy(update={"tags": tags, "retry": retry})


async def create_resource(
    ctx: EngineContext, chain: ResourceChain, *, phase: str = PHASE
) -> CreatedResource | None:
    """Create a fresh resource through ``chain.create`` and read its id.

    Falls back to the resource the baseline request created (also the
    scan's own). Never sends a destructive create outside
    ``safety.destructive_mode``. When no id can be obtained, a coverage note
    on the create endpoint says why and ``None`` is returned.
    """
    create = chain.create
    base = ctx.base_requests.get(create.key)
    if base is None:
        try:
            base = build_baseline_request(create, surface=ctx.surface)
        except Exception:
            return None
    if base.destructive and not ctx.config.safety.destructive_mode:
        return None
    spec = tag_step(base, create, "create", phase)
    fresh = await ctx.send(spec)
    if is_success(fresh):
        found = extract_id(fresh, chain.id_param, chain.resource)
        if found is not None:
            return CreatedResource(spec=spec, exchange=fresh, id=found)
    earlier = ctx.baselines.get(create.key)
    if earlier is not None and is_success(earlier):
        found = extract_id(earlier, chain.id_param, chain.resource)
        if found is not None:
            return CreatedResource(spec=earlier.spec, exchange=earlier, id=found)
    status = response_status(fresh)
    if is_success(fresh):
        ctx.note(
            create.key,
            f"{phase}: no id found in the create response ({chain.label})",
        )
    else:
        shown = f"HTTP {status}" if status is not None else fresh.error_kind.value
        ctx.note(
            create.key,
            f"{phase}: the create step failed ({shown}); chain {chain.label} skipped",
        )
    return None


@dataclass
class _ChainRun:
    chain: ResourceChain
    created: _Created
    owner_read: Exchange
    missing_id: str
    missing_read: Exchange

    @property
    def control_ok(self) -> bool:
        """The nonexistent id answers with something else than the object."""
        return self.missing_read.response is not None and not same_object(
            self.missing_read, self.owner_read
        )

    @property
    def missing_absent(self) -> bool:
        """The nonexistent id is reported as absent (4xx)."""
        status = response_status(self.missing_read)
        return status is not None and 400 <= status < 500


class StatefulPhase:
    """Multi-step tests on CRUD chains (see the module docstring)."""

    name = PHASE
    critical = False
    sends_requests = True

    def __init__(self) -> None:
        self._findings = 0

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return bool(config.scan.stateful)

    async def run(self, ctx: EngineContext) -> None:
        self._findings = 0
        endpoints = [e for e in ctx.endpoints if e.key not in ctx.skipped]
        chains = build_chains(endpoints)
        if not chains:
            ctx.progress(self.name, 0, 0, force=True)
            ctx.log(
                "info",
                "stateful: no CRUD chain found (a collection POST plus a GET on its items)",
            )
            return

        async def worker(chain: ResourceChain) -> None:
            await self._run_chain(ctx, chain)

        done = await ctx.run_bounded(self.name, chains, worker, concurrency=1)
        if done < len(chains) and not ctx.cancelled:
            reason = ctx.budget_stop_reason() or "the scan stopped early"
            ctx.mark_incomplete(
                f"{reason}: {len(chains) - done} resource chain(s) not tested"
            )
        ctx.log(
            "info",
            f"stateful: tested {done} resource chain(s); {self._findings} issue(s)",
        )

    # ------------------------------------------------------------- helpers

    def _tagged(self, spec: RequestSpec, endpoint: Endpoint, step: str) -> RequestSpec:
        return tag_step(spec, endpoint, step, PHASE)

    def _item_request(
        self,
        ctx: EngineContext,
        endpoint: Endpoint,
        chain: ResourceChain,
        created: _Created,
        id_value: str,
        step: str,
    ) -> RequestSpec | None:
        values = dict(created.spec.path_params)
        values[chain.id_param] = id_value
        try:
            spec = build_baseline_request(
                endpoint, surface=ctx.surface, path_values=values
            )
        except Exception as exc:  # pathological schema: skip this step
            logger.debug("no request for %s: %s", endpoint.key, exc)
            return None
        return self._tagged(spec, endpoint, step)

    async def _create(
        self, ctx: EngineContext, chain: ResourceChain
    ) -> _Created | None:
        return await create_resource(ctx, chain)

    def _note(self, ctx: EngineContext, key: str, text: str) -> None:
        record = ctx.coverage.get(key)
        if record is None or text in record.notes or len(record.notes) >= MAX_NOTES:
            return
        record.notes.append(text)

    async def _add(self, ctx: EngineContext, finding: Finding) -> None:
        await ctx.add_finding(finding)
        self._findings += 1

    # ---------------------------------------------------------------- chain

    async def _run_chain(self, ctx: EngineContext, chain: ResourceChain) -> None:
        created = await self._create(ctx, chain)
        if created is None or ctx.should_stop():
            return
        read = self._item_request(
            ctx, chain.reader, chain, created, created.id, "owner read"
        )
        missing = nonexistent_id(created.id)
        missing_spec = self._item_request(
            ctx, chain.reader, chain, created, missing, "nonexistent id"
        )
        if read is None or missing_spec is None:
            return
        owner_read = await ctx.send(read)
        if not is_success(owner_read):
            status = response_status(owner_read)
            self._note(
                ctx,
                chain.reader.key,
                f"stateful: the created resource {created.id!r} could not be read back "
                f"(HTTP {status}); chain {chain.label} skipped",
            )
            return
        missing_read = await ctx.send(missing_spec)
        run = _ChainRun(chain, created, owner_read, missing, missing_read)
        self._note(
            ctx,
            chain.create.key,
            f"stateful: chain {chain.label} — created id {created.id!r}, read back as its owner",
        )
        if not run.control_ok:
            self._note(
                ctx,
                chain.reader.key,
                "stateful: a nonexistent id returns the same object; comparison tests skipped",
            )
        await self._cross_user(ctx, run)
        await self._out_of_order(ctx, run)
        await self._read_after_delete(ctx, run)

    # ------------------------------------------------------------ cross user

    def _other_identity(self, ctx: EngineContext) -> str | None:
        other = ctx.require_check_ctx().secondary_identity()
        if other is None:
            return None
        identities = ctx.config.auth.identities
        if other in identities and identities.get("default") == identities[other]:
            ctx.warn(
                f"stateful: auth identity {other!r} has the same credentials as 'default'; "
                "cross-user tests skipped"
            )
            return None
        return other

    async def _cross_user(self, ctx: EngineContext, run: _ChainRun) -> None:
        chain = run.chain
        other = self._other_identity(ctx)
        if other is None:
            self._note(
                ctx,
                chain.reader.key,
                "stateful: cross-user tests need a second identity (auth.identities.user_b)",
            )
            return
        if ctx.should_stop():
            return
        if run.control_ok:
            await self._cross_user_read(ctx, run, other)
        if chain.updates and not ctx.should_stop():
            await self._cross_user_write(ctx, run, other, chain.updates[0])

    async def _refused(
        self, ctx: EngineContext, key: str, other: str, answer: Exchange
    ) -> None:
        """A refusal answers the question, if the API knows the second user."""
        status = response_status(answer)
        if status in (401, 403, 404, 410) and await second_user_refused(
            ctx.require_check_ctx(), other, status
        ):
            ctx.set_answered(key, "bola")

    async def _cross_user_read(
        self, ctx: EngineContext, run: _ChainRun, other: str
    ) -> None:
        chain = run.chain
        read = self._item_request(
            ctx, chain.reader, chain, run.created, run.created.id, "cross-user read"
        )
        if read is None:
            return
        as_other = await ctx.send(with_identity(read, other))
        if not same_object(as_other, run.owner_read):
            await self._refused(ctx, chain.reader.key, other, as_other)
            self._note(
                ctx,
                chain.reader.key,
                f"stateful: {other!r} cannot read the owner's resource "
                f"(HTTP {response_status(as_other)})",
            )
            return
        anonymous = await ctx.send(without_auth(read))
        if same_object(anonymous, run.owner_read):
            self._note(
                ctx,
                chain.reader.key,
                "stateful: the created resource is readable without credentials "
                "(public resource or missing authentication); not reported as BOLA",
            )
            return
        ctx.set_answered(chain.reader.key, "bola")
        sim = similarity(response_text(as_other), response_text(run.owner_read))
        await self._add(
            ctx,
            _bola_finding(
                ctx,
                chain.reader,
                chain,
                run.created.id,
                other,
                description=(
                    f"The default identity created a resource with {chain.create.method} "
                    f"{chain.create.path} (id {run.created.id!r}). Identity {other!r} then read it "
                    f"with {chain.reader.method} {chain.reader.path} and received the owner's object "
                    f"(similarity {sim:.2f}), while the same request without credentials "
                    f"(HTTP {response_status(anonymous)}) and a nonexistent id "
                    f"(HTTP {response_status(run.missing_read)}) do not return it: object-level "
                    "authorization is not enforced."
                ),
                summary=f"{other!r} read a resource created by 'default'.",
                matched=[
                    f"cross-user read similarity {sim:.2f}",
                    f"anonymous: HTTP {response_status(anonymous)}",
                ],
                exchanges=[as_other, anonymous, run.missing_read],
                baseline=run.owner_read,
            ),
        )

    async def _cross_user_write(
        self, ctx: EngineContext, run: _ChainRun, other: str, update: Endpoint
    ) -> None:
        chain = run.chain
        spec = self._item_request(
            ctx, update, chain, run.created, run.created.id, "cross-user write"
        )
        if spec is None:
            return
        point = _canary_point(spec, update, ctx.surface)
        if point is None:
            self._note(
                ctx,
                update.key,
                "stateful: no string field to carry a write canary; cross-user write skipped",
            )
            return
        canary = "ck-stateful-" + stable_id(
            "canary", chain.label, run.created.id, length=10
        )
        if canary in response_text(run.owner_read):
            return
        body = spec.body
        if not isinstance(body, JsonBody):  # _canary_point only accepts JSON bodies
            return
        try:
            value = set_pointer(
                copy.deepcopy(body.value), split_pointer(point.name), canary
            )
        except (KeyError, ValueError, TypeError):
            return
        spec = spec.model_copy(update={"body": JsonBody(value=value)})
        write = await ctx.send(with_identity(spec, other))
        if response_status(write) not in APPLIED:
            await self._refused(ctx, update.key, other, write)
            self._note(
                ctx,
                update.key,
                f"stateful: {other!r} cannot modify the owner's resource (HTTP {response_status(write)})",
            )
            return
        read = self._item_request(
            ctx,
            chain.reader,
            chain,
            run.created,
            run.created.id,
            "owner read after write",
        )
        if read is None:
            return
        after = await ctx.send(read)
        if not is_success(after) or canary not in response_text(after):
            self._note(
                ctx,
                update.key,
                f"stateful: {other!r} got HTTP {response_status(write)} for a write to the owner's "
                "resource, but the change was not persisted",
            )
            return
        ctx.set_answered(update.key, "bola")
        await self._add(
            ctx,
            _bola_finding(
                ctx,
                update,
                chain,
                run.created.id,
                other,
                description=(
                    f"Identity {other!r} modified a resource owned by the default identity "
                    f"(id {run.created.id!r}) with {update.method} {update.path}: the marker "
                    f"{canary!r} written into {point.display_name!r} by {other!r} is returned "
                    "when the owner reads the resource. Object-level authorization is not "
                    "enforced on writes."
                ),
                summary=f"{other!r} modified a resource created by 'default'.",
                matched=[f"canary {canary} persisted"],
                exchanges=[write, after],
                baseline=run.owner_read,
                payload=canary,
            ),
        )

    # ---------------------------------------------------------- out of order

    async def _out_of_order(self, ctx: EngineContext, run: _ChainRun) -> None:
        chain = run.chain
        if not chain.dependents or not run.missing_absent:
            return
        destructive = ctx.config.safety.destructive_mode
        for dependent in chain.dependents:
            if ctx.should_stop():
                return
            if dependent.method == "PUT":
                continue  # PUT may legitimately create (upsert) the resource
            if dependent.method == "PATCH" and not destructive:
                self._note(
                    ctx,
                    dependent.key,
                    "stateful: out-of-order test skipped (PATCH on a resource the scan did not "
                    "create needs safety.destructive_mode)",
                )
                continue
            spec = self._item_request(
                ctx, dependent, chain, run.created, run.missing_id, "out of order"
            )
            if spec is None or (spec.destructive and not destructive):
                continue
            answer = await ctx.send(spec)
            status = response_status(answer)
            if status not in APPLIED:
                continue
            recheck_spec = self._item_request(
                ctx, chain.reader, chain, run.created, run.missing_id, "nonexistent id"
            )
            if recheck_spec is None:
                continue
            recheck = await ctx.send(recheck_spec)
            recheck_status = response_status(recheck)
            if recheck_status is None or not 400 <= recheck_status < 500:
                continue  # the step created the parent (upsert) or the control changed
            await self._add(
                ctx, _out_of_order_finding(ctx, dependent, run, answer, recheck)
            )

    # ------------------------------------------------------- read after delete

    async def _read_after_delete(self, ctx: EngineContext, run: _ChainRun) -> None:
        chain = run.chain
        delete = chain.delete
        if delete is None:
            return
        if not ctx.config.safety.destructive_mode:
            self._note(
                ctx,
                delete.key,
                "stateful: read-after-delete skipped (needs safety.destructive_mode)",
            )
            return
        if ctx.should_stop():
            return
        spec = self._item_request(
            ctx, delete, chain, run.created, run.created.id, "delete"
        )
        if spec is None:
            return
        deleted = await ctx.send(spec)
        if response_status(deleted) not in APPLIED:
            self._note(
                ctx,
                delete.key,
                f"stateful: deleting the created resource returned HTTP {response_status(deleted)}",
            )
            return
        if not run.control_ok:
            return
        reads: list[Exchange] = []
        for step in ("read after delete", "second read after delete"):
            read = self._item_request(
                ctx, chain.reader, chain, run.created, run.created.id, step
            )
            if read is None:
                return
            after = await ctx.send(read)
            if not same_object(after, run.owner_read) or looks_soft_deleted(after):
                return
            reads.append(after)
        await self._add(
            ctx, _read_after_delete_finding(ctx, delete, run, deleted, reads)
        )


# --------------------------------------------------------------------------- findings


def _bola_profile(ctx: EngineContext) -> AttackProfile | None:
    found = ctx.profiles_for("bola")
    return found[0] if found else None


def _id_point(chain: ResourceChain) -> InjectionPoint:
    return InjectionPoint(
        location=ParamLocation.PATH, name=chain.id_param, json_type="string"
    )


def _bola_finding(
    ctx: EngineContext,
    endpoint: Endpoint,
    chain: ResourceChain,
    id_value: str,
    other: str,
    *,
    description: str,
    summary: str,
    matched: list[str],
    exchanges: list[Exchange],
    baseline: Exchange,
    payload: str | None = None,
) -> Finding:
    profile = _bola_profile(ctx)
    return make_finding(
        rule_id="bola.cross_user",
        title="Broken object level authorization (cross-user access)",
        severity=Severity.HIGH,
        confidence=Confidence.CERTAIN,
        description=description,
        evidence=Evidence(
            summary=summary, matched=matched, exchanges=exchanges, baseline=baseline
        ),
        method=endpoint.method,
        path=endpoint.path,
        category="access-control",
        profile=profile,
        point=_id_point(chain),
        payload=payload,
        cwe=list(profile.cwe) if profile else list(DEFAULT_BOLA_CWE),
        owasp=list(profile.owasp) if profile else list(DEFAULT_BOLA_OWASP),
        remediation=profile.remediation if profile else DEFAULT_BOLA_REMEDIATION,
        references=list(profile.references)
        if profile
        else [
            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
        ],
        tags=["stateful", "bola", "cross-user"],
    )


def _out_of_order_finding(
    ctx: EngineContext,
    dependent: Endpoint,
    run: _ChainRun,
    answer: Exchange,
    recheck: Exchange,
) -> Finding:
    chain = run.chain
    status = response_status(answer)
    return make_finding(
        rule_id="stateful.out-of-order",
        title="Dependent operation accepted for a nonexistent resource",
        severity=Severity.LOW,
        confidence=Confidence.FIRM,
        description=(
            f"{dependent.method} {dependent.path} depends on a resource created by "
            f"{chain.create.method} {chain.create.path} (path parameter {chain.id_param!r}). "
            f"Sent with an id that does not exist ({run.missing_id!r}; "
            f"{chain.reader.method} {chain.reader.path} answers HTTP "
            f"{response_status(run.missing_read)} before and HTTP {response_status(recheck)} "
            f"after), it still succeeded with HTTP {status}: the workflow step is accepted out "
            "of order, without its prerequisite, which can create orphaned records or bypass "
            "the intended business flow."
        ),
        evidence=Evidence(
            summary=f"Step accepted (HTTP {status}) for a nonexistent {chain.id_param}.",
            matched=[f"HTTP {status} for nonexistent id {run.missing_id}"],
            exchanges=[answer, run.missing_read, recheck],
            baseline=run.owner_read,
        ),
        method=dependent.method,
        path=dependent.path,
        category="business-logic",
        point=_id_point(chain),
        payload=run.missing_id,
        cwe=["CWE-841"],
        owasp=[
            "API6:2023 Unrestricted Access to Sensitive Business Flows",
            "A04:2021 Insecure Design",
        ],
        remediation=(
            "Verify that every resource referenced by a request exists, belongs to the caller "
            "and is in the state the operation requires before performing it; reject the "
            "request with 404/409 otherwise."
        ),
        references=["https://cwe.mitre.org/data/definitions/841.html"],
        tags=["stateful", "workflow"],
    )


def _read_after_delete_finding(
    ctx: EngineContext,
    delete: Endpoint,
    run: _ChainRun,
    deleted: Exchange,
    reads: list[Exchange],
) -> Finding:
    chain = run.chain
    return make_finding(
        rule_id="stateful.read-after-delete",
        title="Deleted resource is still served",
        severity=Severity.MEDIUM,
        confidence=Confidence.FIRM,
        description=(
            f"{delete.method} {delete.path} answered HTTP {response_status(deleted)} for the "
            f"resource the scan created (id {run.created.id!r}), but {chain.reader.method} "
            f"{chain.reader.path} still returns the same object twice afterwards (a nonexistent id "
            f"answers HTTP {response_status(run.missing_read)}), and nothing marks it as deleted. "
            "Data users believe deleted remains accessible."
        ),
        evidence=Evidence(
            summary="The resource is still readable after a successful DELETE.",
            matched=[
                f"DELETE → HTTP {response_status(deleted)}",
                "object still served twice",
            ],
            exchanges=[deleted, *reads],
            baseline=run.owner_read,
        ),
        method=delete.method,
        path=delete.path,
        category="business-logic",
        point=_id_point(chain),
        cwe=["CWE-672"],
        owasp=["A04:2021 Insecure Design"],
        remediation=(
            "Make DELETE remove the resource (or mark it deleted and filter it out of every "
            "read path), and answer reads of deleted resources with 404/410."
        ),
        references=["https://cwe.mitre.org/data/definitions/672.html"],
        tags=["stateful", "lifecycle"],
    )


__all__ = [
    "CreatedResource",
    "ResourceChain",
    "StatefulPhase",
    "build_chains",
    "create_resource",
    "extract_id",
    "find_chain",
    "looks_soft_deleted",
    "nonexistent_id",
    "same_object",
    "tag_step",
]
