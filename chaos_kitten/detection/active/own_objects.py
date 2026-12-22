"""Find objects of the first user that the BOLA check can test with.

An API description rarely has an example id that belongs to the scan's first
user. This module looks for one in what the API itself says, with ``GET``
requests to operations that the user did not exclude:

* the first user's own record (``/users/{id}``), from ``GET /me`` and the like;
* the pages that list the objects (``GET /orders`` for ``/orders/{id}``), read
  as both users: what the second user is listed too may be shared;
* the object that the scan's own ``POST`` to the collection created.

It says where each id came from and leaves the judging of ownership to
:class:`~chaos_kitten.detection.active.access_control.BolaCheck`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from typing import Any, Final

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import (
    CheckContext,
    is_success,
    response_status,
    response_text,
)
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.common import ParamLocation
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import build_baseline_request, with_identity

#: Objects tried per endpoint.
MAX_OBJECTS: Final = 3
#: Listed objects looked at per page.
MAX_ITEMS: Final = 200
#: Members looked at per listed object.
MAX_KEYS: Final = 100
#: Other pages tried when the collection itself lists nothing.
MAX_OTHER_LISTS: Final = 2

_PLACEHOLDER: Final = re.compile(r"\{([^{}/]+)\}")
_ID_VALUE: Final = re.compile(r"^[A-Za-z0-9._~:@+=-]{1,200}$")
_WRAPPERS: Final = ("data", "result", "item", "object", "record", "payload")
#: ``/orders/mine``: last words of a path that lists the segment before it.
_LIST_WORDS: Final = frozenset({"mine", "my", "all", "list", "recent", "latest"})


def normalized(name: str) -> str:
    """``orderId`` / ``Order-ID`` → ``order_id``."""
    return "_".join(name_tokens(name)) or name.lower()


@lru_cache(maxsize=4096)
def _short_key(key: str) -> str:
    return normalized(key)


def _key(key: object) -> str:
    """A JSON member name, normalized. The target chooses it: long ones are cut."""
    return _short_key(str(key)[:100])


def _singular(word: str) -> str:
    lower = word.lower()
    if lower.endswith("ies") and len(lower) > 4:
        return lower[:-3] + "y"
    if lower.endswith("s") and not lower.endswith("ss") and len(lower) > 3:
        return lower[:-1]
    return lower


def _noun(segment: str) -> str:
    return _singular(normalized(segment))


def _id_text(value: Any) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        return None
    text = str(value).strip()
    return text if _ID_VALUE.match(text) else None


def may_read(endpoint: Endpoint, config: ChaosKittenConfig) -> bool:
    """Whether the scan may ask ``endpoint`` for help with testing another one.

    Never what the user excluded. ``scan.include_endpoints`` only picks what is
    tested, so an operation outside it may still be read.
    """
    from chaos_kitten.planning.planner import endpoint_skip_reason

    scan = config.scan.model_copy(update={"include_endpoints": []})
    return (
        endpoint_skip_reason(endpoint, config.model_copy(update={"scan": scan})) is None
    )


def _json(exchange: Exchange | None) -> Any:
    try:
        return json.loads(response_text(exchange))
    except (ValueError, RecursionError):
        return None


def listed_items(data: Any) -> list[Any]:
    """The objects (or plain ids) of a list answer, also inside a wrapper."""
    if isinstance(data, list):
        return data[:MAX_ITEMS]
    if not isinstance(data, dict):
        return []
    inner = [data, *(v for v in data.values() if isinstance(v, dict))]
    for node in inner:
        for value in node.values():
            if isinstance(value, list) and any(isinstance(i, dict) for i in value):
                return value[:MAX_ITEMS]
    return []


def object_id(item: Any, parameter: str, resource: str) -> str | None:
    """The value of ``item`` that fills ``parameter`` in ``/resource/{parameter}``."""
    if not isinstance(item, dict):
        return _id_text(item)
    noun = _noun(resource)
    wanted = normalized(parameter)
    names = [wanted, "id", f"{noun}_id", "uuid", "guid"]
    if wanted.startswith(noun + "_"):
        names.insert(1, wanted[len(noun) + 1 :])  # orderNumber: "number"
    values = {_key(key): value for key, value in islice(item.items(), MAX_KEYS)}
    for name in names:
        found = _id_text(values.get(name))
        if found is not None:
            return found
    return None


@dataclass(frozen=True)
class OwnObject:
    """A request, as the first user, for an object that may be theirs."""

    request: RequestSpec
    source: str
    #: What the API said about the object: list entries, the create answer.
    documents: tuple[Any, ...] = ()
    #: The scan created the object (or its parent) as the first user.
    created: bool = False
    #: Whether the second user is listed it too (``None``: not known).
    listed_to_other: bool | None = None
    #: What the page lists to each user.
    listed: tuple[tuple[Any, ...], tuple[Any, ...]] = ((), ())
    #: The request for the page that listed it.
    page: RequestSpec | None = None


@dataclass
class _Value:
    text: str
    source: str
    documents: list[Any] = field(default_factory=list)
    created: bool = False
    listed_to_other: bool | None = None
    listed: tuple[tuple[Any, ...], tuple[Any, ...]] = ((), ())
    page: RequestSpec | None = None


@dataclass
class _Search:
    ctx: CheckContext
    mine: str
    other: str
    own_id: Callable[[str, str], str | None]
    is_principal: Callable[[str], bool]
    reasons: list[str] = field(default_factory=list)

    # -------------------------------------------------------------- operations

    def _operations(self, method: str) -> list[Endpoint]:
        return [
            e
            for e in self.ctx.surface.endpoints
            if e.method == method and e.graphql is None and e.mcp is None
        ]

    def _lists(self, target: Endpoint, prefix: str, resource: str) -> list[Endpoint]:
        """Operations that list the objects below ``prefix``, the likeliest first."""
        found: list[Endpoint] = []
        others: list[Endpoint] = []
        for endpoint in self._operations("GET"):
            if endpoint.base_path != target.base_path:
                continue
            path = endpoint.path.rstrip("/")
            if path == prefix:
                found.append(endpoint)
                continue
            if "{" in path or any(p.required for p in endpoint.parameters):
                continue
            segments = [s for s in path.split("/") if s]
            if len(segments) > 1 and normalized(segments[-1]) in _LIST_WORDS:
                segments.pop()
            last = normalized(segments[-1]) if segments else ""
            if _singular(last.removeprefix("my_")) == _noun(resource):
                others.append(endpoint)
        return found + others[:MAX_OTHER_LISTS]

    # ---------------------------------------------------------------- requests

    def _request(
        self, endpoint: Endpoint, values: dict[str, str], *, bare: bool = False
    ) -> RequestSpec | None:
        """The benign request of ``endpoint``; ``bare`` leaves optional filters out."""
        try:
            spec = build_baseline_request(
                endpoint, surface=self.ctx.surface, path_values=values
            )
        except Exception:  # noqa: BLE001 - an odd schema must not break the check
            return None
        if spec.destructive:
            return None
        if bare:
            optional = {
                p.name
                for p in endpoint.params_in(ParamLocation.QUERY)
                if not p.required
            }
            query = [
                (k, v) for k, v in spec.query if k.partition("[")[0] not in optional
            ]
            if query == spec.query:
                return None
            spec = spec.model_copy(update={"query": query})
        return with_identity(spec, self.mine)

    async def _page(
        self, endpoint: Endpoint, values: dict[str, str]
    ) -> tuple[RequestSpec, Exchange, list[Any]] | None:
        """What ``endpoint`` lists to the first user."""
        answer: Exchange | None = None
        for bare in (False, True):
            spec = self._request(endpoint, values, bare=bare)
            if spec is None:
                continue
            cached = self.ctx.baseline(endpoint.key)
            if (
                not bare
                and cached is not None
                and is_success(cached)
                and cached.spec.identity == self.mine
                and cached.spec.path_params == spec.path_params
            ):
                answer = cached
            else:
                answer = await self.ctx.send(spec)
            items = listed_items(_json(answer)) if is_success(answer) else []
            if items:
                return spec, answer, items
        if answer is not None:
            self.reasons.append(
                f"{endpoint.key} listed nothing for {self.mine!r}"
                if is_success(answer)
                else f"{endpoint.key} answered HTTP {response_status(answer) or 'nothing'}"
            )
        return None

    # ------------------------------------------------------------------ values

    async def values(
        self,
        target: Endpoint,
        prefix: str,
        name: str,
        known: dict[str, str],
        example: str | None,
    ) -> list[_Value]:
        """Values of the path parameter ``name`` that follows ``prefix``.

        First those that only the first user is listed. ``example`` is the id
        in the API description: when a page lists it, it is among them, so that
        what the page says about it can settle a doubt.
        """
        resource = prefix.rsplit("/", 1)[-1]
        principal = self.is_principal(resource)
        found: dict[str, _Value] = {}
        own = self.own_id(name, resource) if principal else None
        if principal:
            if own is not None:
                found[own] = _Value(own, f"it is the id of {self.mine!r}")
        elif (
            created := self._created(target, prefix, name, resource, known)
        ) is not None:
            found[created.text] = created
        for endpoint in self._lists(target, prefix, resource):
            if found and principal and endpoint.path.rstrip("/") != prefix:
                break  # only the directory itself says who may see the record
            if not may_read(endpoint, self.ctx.config):
                self.reasons.append(f"{endpoint.key} is excluded from this scan")
                continue
            page = await self._page(endpoint, known)
            if page is None:
                continue
            if await self._add_page(found, endpoint, page, name, resource):
                break
        if principal and own is not None:
            found = {own: found[own]}  # the other records are other people's
        ranked = sorted(
            found.values(),
            key=lambda v: (v.listed_to_other is True, v.listed_to_other is None),
        )
        first = [v for v in ranked if v.text == example and v.documents]
        rest = [v for v in ranked if v not in first]
        return [*rest[: MAX_OBJECTS - len(first)], *first]

    def _created(
        self,
        target: Endpoint,
        prefix: str,
        name: str,
        resource: str,
        known: dict[str, str],
    ) -> _Value | None:
        """The object that the scan's own request to the collection created."""
        for endpoint in self._operations("POST"):
            if (
                endpoint.path.rstrip("/") != prefix
                or endpoint.base_path != target.base_path
            ):
                continue
            made = self.ctx.baseline(endpoint.key)
            if (
                made is None
                or not is_success(made)
                or made.spec.identity != self.mine
                or any(made.spec.path_params.get(k) != v for k, v in known.items())
            ):
                continue
            body = _json(made)
            documents = [body] if isinstance(body, dict) else []
            if documents:
                documents += [
                    v
                    for k, v in body.items()
                    if isinstance(v, dict)
                    and (
                        normalized(str(k)) in _WRAPPERS
                        or _noun(str(k)) == _noun(resource)
                    )
                ]
            for document in documents:
                text = object_id(document, name, resource)
                if text is not None:
                    return _Value(
                        text,
                        f"the scan created it with {endpoint.key} as {self.mine!r}",
                        [document],
                        created=True,
                    )
        return None

    async def _add_page(
        self,
        found: dict[str, _Value],
        endpoint: Endpoint,
        page: tuple[RequestSpec, Exchange, list[Any]],
        name: str,
        resource: str,
    ) -> bool:
        spec, _answer, items = page
        ids = {t: i for i in items if (t := object_id(i, name, resource)) is not None}
        if not ids:
            self.reasons.append(
                f"the objects that {endpoint.key} lists have no usable id"
            )
            return False
        theirs: list[Any] = []
        known_to_other: set[str] | None = None
        reply = await self.ctx.send(with_identity(spec, self.other))
        if is_success(reply):
            theirs = listed_items(_json(reply))
            known_to_other = {
                t for i in theirs if (t := object_id(i, name, resource)) is not None
            }
        elif response_status(reply) in (401, 403, 404):
            known_to_other = set()
        for text, item in ids.items():
            value = found.setdefault(
                text, _Value(text, f"{endpoint.key} lists it to {self.mine!r}")
            )
            value.documents.append(item)
            value.listed = (tuple(items), tuple(theirs))
            value.page = spec
            if known_to_other is not None:
                value.listed_to_other = text in known_to_other
        return True


async def find_own_objects(
    ctx: CheckContext,
    endpoint: Endpoint,
    base: RequestSpec,
    other: str,
    *,
    own_id: Callable[[str, str], str | None],
    is_principal: Callable[[str], bool],
) -> tuple[list[OwnObject], str]:
    """Requests for objects of the first user, and why there are not more.

    ``own_id(parameter, resource)`` is the first user's own id where the
    resource is a list of users (``is_principal``). Path parameters are filled
    from left to right, so ``/orders/{id}/items/{item}`` gets an item of one of
    the user's orders.
    """
    mine = base.identity or "default"
    search = _Search(ctx, mine, other, own_id, is_principal)
    segments = [s for s in endpoint.path.split("/") if s]
    names: list[tuple[str, str]] = []
    for index, segment in enumerate(segments):
        match = _PLACEHOLDER.fullmatch(segment)
        if match is not None:
            names.append((match.group(1), "/" + "/".join(segments[:index])))
        elif "{" in segment:
            return [], "its path does not have the id as a part of its own"
    if not names:
        return [], "the id is not in its path"

    known: dict[str, str] = {}
    parents: list[_Value] = []
    values: list[_Value] = []
    for position, (name, prefix) in enumerate(names):
        if prefix == "/":
            return [], "nothing in its path says what the id stands for"
        example = base.path_params.get(name)
        values = await search.values(endpoint, prefix, name, known, example)
        if position < len(names) - 1:
            if values:
                parents.append(values[0])
                known[name] = values[0].text
            else:
                known[name] = base.path_params.get(name, "1")
    objects: list[OwnObject] = []
    own_parents = [p for p in parents if p.listed_to_other is not True]
    for value in values:
        spec = search._request(endpoint, {**known, names[-1][0]: value.text})
        if spec is None:
            continue
        listed_to_other = value.listed_to_other
        if parents and listed_to_other and parents[-1].listed_to_other is not True:
            # The second user is listed the contents of an object that they are
            # not listed: that may be the bug itself, and is no sign of sharing.
            listed_to_other = None
        objects.append(
            OwnObject(
                request=spec,
                source=value.source,
                documents=tuple(d for v in (*own_parents, value) for d in v.documents),
                created=value.created,
                listed_to_other=listed_to_other,
                listed=value.listed,
                page=value.page,
            )
        )
    if objects:
        return objects, ""
    reasons = "; ".join(dict.fromkeys(search.reasons[:3]))
    resource = names[-1][1].rsplit("/", 1)[-1]
    return [], reasons or f"no GET operation of the API lists its {resource}"


__all__ = [
    "MAX_OBJECTS",
    "OwnObject",
    "find_own_objects",
    "listed_items",
    "may_read",
    "object_id",
]
