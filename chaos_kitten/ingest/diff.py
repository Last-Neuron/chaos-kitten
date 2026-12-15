"""Security-aware diff of two :class:`~chaos_kitten.models.ApiSurface` objects.

Used by ``chaos-kitten diff`` and delta scans in CI: it tells which endpoints
are new or changed (so only those need scanning) and flags changes that weaken
security, with a severity per change kind:

==========================  ========  =============================================
kind                        severity  meaning
==========================  ========  =============================================
``auth_removed``            critical  endpoint required auth, now it does not
``auth_made_optional``      critical  an anonymous (``{}``) alternative was added
``auth_weakened``           high      a stronger scheme was replaced by a weaker one
``scopes_reduced``          medium    OAuth scopes were dropped (scope downgrade)
``endpoint_added_public``   medium    new endpoint without auth in an authenticated API
``body_field_added``        low/med.  new request field (medium if privilege-like)
``param_added``             low/med.  new parameter (medium if debug/admin-like)
==========================  ========  =============================================

Request fields are compared by path through nested objects, arrays and
``oneOf``/``anyOf``/``allOf`` branches (``user.role``, GraphQL ``input.isAdmin``,
``data.attributes.admin``); a new subtree is reported once, at its top, and
is medium when any field inside it looks privileged.

Everything else (removed endpoints, type changes, response codes...) is
``info``. Endpoints are matched by method + path template with parameter
names ignored, so ``/u/{id}`` and ``/u/{userId}`` are the same endpoint. The
diff is a pure function: same inputs, same output.
"""

from __future__ import annotations

import re
from enum import Enum
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field

from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.schemas import object_properties, primary_type, required_names
from chaos_kitten.models.common import Severity
from chaos_kitten.models.surface import ApiSurface, Endpoint, SecurityScheme

_TEMPLATE: Final = re.compile(r"\{[^{}/]*\}")
_PRIVILEGED_TOKENS: Final = frozenset(
    {
        "admin",
        "role",
        "roles",
        "permission",
        "permissions",
        "privilege",
        "privileges",
        "scope",
        "scopes",
        "superuser",
        "staff",
        "owner",
        "verified",
        "balance",
        "credit",
        "credits",
        "debug",
        "internal",
        "bypass",
        "override",
        "sudo",
        "impersonate",
        "tenant",
        "group",
        "groups",
    }
)


class ChangeKind(str, Enum):
    """What changed about an endpoint (or the API as a whole)."""

    ENDPOINT_ADDED = "endpoint_added"
    ENDPOINT_ADDED_PUBLIC = "endpoint_added_public"
    ENDPOINT_REMOVED = "endpoint_removed"
    AUTH_REMOVED = "auth_removed"
    AUTH_MADE_OPTIONAL = "auth_made_optional"
    AUTH_WEAKENED = "auth_weakened"
    AUTH_CHANGED = "auth_changed"
    AUTH_ADDED = "auth_added"
    SCOPES_REDUCED = "scopes_reduced"
    SCOPES_ADDED = "scopes_added"
    PARAM_ADDED = "param_added"
    PARAM_REMOVED = "param_removed"
    PARAM_CHANGED = "param_changed"
    BODY_ADDED = "body_added"
    BODY_REMOVED = "body_removed"
    BODY_MEDIA_TYPE_CHANGED = "body_media_type_changed"
    BODY_FIELD_ADDED = "body_field_added"
    BODY_FIELD_REMOVED = "body_field_removed"
    RESPONSES_CHANGED = "responses_changed"
    DEPRECATED = "deprecated"
    SCHEME_REMOVED = "scheme_removed"
    SCHEME_CHANGED = "scheme_changed"

    @property
    def security_relevant(self) -> bool:
        return self in _SECURITY_KINDS


_SECURITY_KINDS: Final = frozenset(
    {
        ChangeKind.ENDPOINT_ADDED_PUBLIC,
        ChangeKind.AUTH_REMOVED,
        ChangeKind.AUTH_MADE_OPTIONAL,
        ChangeKind.AUTH_WEAKENED,
        ChangeKind.SCOPES_REDUCED,
        ChangeKind.PARAM_ADDED,
        ChangeKind.BODY_FIELD_ADDED,
        ChangeKind.SCHEME_CHANGED,
    }
)


class Change(BaseModel):
    """One typed change with its severity and a human-readable detail."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: ChangeKind
    severity: Severity
    detail: str
    name: str | None = None


class EndpointChange(BaseModel):
    """All changes of one endpoint present in both surfaces."""

    model_config = ConfigDict(extra="forbid")

    key: str
    method: str
    path: str
    old_path: str
    changes: list[Change] = Field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        return max(
            (c.severity for c in self.changes),
            default=Severity.INFO,
            key=lambda s: s.rank,
        )

    @property
    def security_regression(self) -> bool:
        return any(
            c.kind.security_relevant and c.severity >= Severity.MEDIUM
            for c in self.changes
        )


class SurfaceDiff(BaseModel):
    """Result of :func:`diff_surfaces`."""

    model_config = ConfigDict(extra="forbid")

    added: list[Endpoint] = Field(default_factory=list)
    removed: list[Endpoint] = Field(default_factory=list)
    changed: list[EndpointChange] = Field(default_factory=list)
    added_changes: list[EndpointChange] = Field(
        default_factory=list,
        description="Per added endpoint, the ENDPOINT_ADDED* change.",
    )
    changed_endpoints: list[Endpoint] = Field(
        default_factory=list,
        description="New versions of the changed endpoints (same order).",
    )
    global_changes: list[Change] = Field(default_factory=list)
    unchanged_count: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed or self.global_changes)

    @property
    def delta_endpoints(self) -> list[Endpoint]:
        """Endpoints worth (re)scanning: new ones and changed ones (new version)."""
        return [*self.added, *self.changed_endpoints]

    @property
    def all_changes(self) -> list[tuple[str, Change]]:
        out: list[tuple[str, Change]] = [("*", c) for c in self.global_changes]
        for group in (*self.added_changes, *self.changed):
            out.extend((group.key, c) for c in group.changes)
        out.extend(
            (
                ep.key,
                Change(
                    kind=ChangeKind.ENDPOINT_REMOVED,
                    severity=Severity.INFO,
                    detail="endpoint removed from the spec (check it is really gone)",
                ),
            )
            for ep in self.removed
        )
        return out

    @property
    def security_regressions(self) -> list[tuple[str, Change]]:
        """Security-relevant changes of medium severity or worse."""
        return [
            (key, c)
            for key, c in self.all_changes
            if c.kind.security_relevant and c.severity >= Severity.MEDIUM
        ]

    @property
    def max_severity(self) -> Severity:
        return max(
            (c.severity for _, c in self.all_changes),
            default=Severity.INFO,
            key=lambda s: s.rank,
        )

    def summary(self) -> dict[str, Any]:
        """Counts suitable for CLI tables and JSON output."""
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "changed": len(self.changed),
            "unchanged": self.unchanged_count,
            "security_regressions": len(self.security_regressions),
            "max_severity": self.max_severity.value,
        }


# --------------------------------------------------------------------------- matching


def match_key(endpoint: Endpoint) -> str:
    """Method + path template with parameter names erased (+ GraphQL field)."""
    path = _TEMPLATE.sub("{}", endpoint.base_path + endpoint.path).rstrip("/") or "/"
    key = f"{endpoint.method} {path}"
    if endpoint.graphql is not None:
        key += f"#{endpoint.graphql.operation_type}.{endpoint.graphql.field_name}"
    return key


def _privileged(name: str) -> bool:
    return any(
        t in _PRIVILEGED_TOKENS for t in name_tokens(name)
    ) or name.lower().startswith("is_")


# --------------------------------------------------------------------------- security


def _scheme_strength(scheme: SecurityScheme | None) -> int:
    if scheme is None:
        return 2  # unknown scheme: neutral
    if scheme.type in ("oauth2", "openIdConnect", "mutualTLS"):
        return 4
    if scheme.type == "http":
        return 3 if (scheme.scheme or "").lower() in ("bearer", "digest", "hoba") else 2
    if scheme.type == "apiKey":
        return (
            1 if scheme.location is not None and scheme.location.value == "query" else 2
        )
    return 2


def _requirements(endpoint: Endpoint) -> list[dict[str, list[str]]] | None:
    if endpoint.security_requirements is not None:
        return endpoint.security_requirements
    if endpoint.security is None:
        return None
    return [{name: [] for name in req} for req in endpoint.security]


def _security_changes(
    old: Endpoint,
    new: Endpoint,
    old_schemes: dict[str, SecurityScheme],
    new_schemes: dict[str, SecurityScheme],
) -> list[Change]:
    old_req, new_req = _requirements(old), _requirements(new)
    old_auth, new_auth = old.requires_auth, new.requires_auth
    old_optional = bool(old_req) and any(len(r) == 0 for r in old_req or [])
    new_optional = bool(new_req) and any(len(r) == 0 for r in new_req or [])
    changes: list[Change] = []
    if old_auth and not new_auth:
        if new_optional:
            return [
                Change(
                    kind=ChangeKind.AUTH_MADE_OPTIONAL,
                    severity=Severity.CRITICAL,
                    detail="authentication became optional (anonymous access allowed)",
                )
            ]
        return [
            Change(
                kind=ChangeKind.AUTH_REMOVED,
                severity=Severity.CRITICAL,
                detail="authentication requirement removed",
            )
        ]
    if not old_auth and new_auth:
        return [
            Change(
                kind=ChangeKind.AUTH_ADDED,
                severity=Severity.INFO,
                detail="authentication now required",
            )
        ]
    if old_optional and not new_optional and new_auth:
        return [
            Change(
                kind=ChangeKind.AUTH_ADDED,
                severity=Severity.INFO,
                detail="authentication no longer optional",
            )
        ]
    if not (old_req and new_req):
        return changes

    old_sets = [frozenset(r) for r in old_req if r]
    new_sets = [frozenset(r) for r in new_req if r]
    if set(old_sets) != set(new_sets):

        def strength(
            sets: list[frozenset[str]], schemes: dict[str, SecurityScheme]
        ) -> int:
            return min(
                (
                    max((_scheme_strength(schemes.get(n)) for n in s), default=0)
                    for s in sets
                ),
                default=0,
            )

        old_strength = strength(old_sets, old_schemes)
        new_strength = strength(new_sets, new_schemes)
        added = sorted(
            {n for s in new_sets for n in s} - {n for s in old_sets for n in s}
        )
        removed = sorted(
            {n for s in old_sets for n in s} - {n for s in new_sets for n in s}
        )
        detail = f"security schemes changed (removed: {', '.join(removed) or '-'}; added: {', '.join(added) or '-'})"
        # A new alternative that is a strict subset of an old requirement set
        # (and no superset of any) means a factor of an AND was dropped.
        dropped_factor = any(
            not any(o <= n for o in old_sets) and any(n < o for o in old_sets)
            for n in new_sets
        )
        if new_strength < old_strength or dropped_factor:
            changes.append(
                Change(
                    kind=ChangeKind.AUTH_WEAKENED, severity=Severity.HIGH, detail=detail
                )
            )
        else:
            changes.append(
                Change(
                    kind=ChangeKind.AUTH_CHANGED, severity=Severity.LOW, detail=detail
                )
            )

    old_scopes = {n: set(s) for r in old_req for n, s in r.items()}
    new_scopes = {n: set(s) for r in new_req for n, s in r.items()}
    for scheme_name in sorted(set(old_scopes) & set(new_scopes)):
        lost = old_scopes[scheme_name] - new_scopes[scheme_name]
        gained = new_scopes[scheme_name] - old_scopes[scheme_name]
        if lost:
            changes.append(
                Change(
                    kind=ChangeKind.SCOPES_REDUCED,
                    severity=Severity.MEDIUM,
                    detail=f"{scheme_name}: scope(s) {', '.join(sorted(lost))} no longer required"
                    + (f" (now: {', '.join(sorted(gained))})" if gained else ""),
                    name=scheme_name,
                )
            )
        elif gained:
            changes.append(
                Change(
                    kind=ChangeKind.SCOPES_ADDED,
                    severity=Severity.INFO,
                    detail=f"{scheme_name}: now also requires {', '.join(sorted(gained))}",
                    name=scheme_name,
                )
            )
    return changes


# --------------------------------------------------------------------------- params / bodies


def _param_key(endpoint: Endpoint, index: dict[str, int]) -> dict[tuple[str, str], Any]:
    """Parameters keyed by (location, name); path params keyed by position."""
    params: dict[tuple[str, str], Any] = {}
    for p in endpoint.parameters:
        if p.location.value == "path":
            params[("path", str(index.get(p.name, p.name)))] = p
        else:
            key_name = p.name.lower() if p.location.value == "header" else p.name
            params[(p.location.value, key_name)] = p
    return params


def _path_positions(endpoint: Endpoint) -> dict[str, int]:
    names = re.findall(r"\{([^{}/]+)\}", endpoint.path)
    return {name: i for i, name in enumerate(names)}


def _param_changes(old: Endpoint, new: Endpoint) -> list[Change]:
    old_params = _param_key(old, _path_positions(old))
    new_params = _param_key(new, _path_positions(new))
    changes: list[Change] = []
    for key in new_params.keys() - old_params.keys():
        p = new_params[key]
        severity = Severity.MEDIUM if _privileged(p.name) else Severity.LOW
        changes.append(
            Change(
                kind=ChangeKind.PARAM_ADDED,
                severity=severity,
                detail=f"new {p.location.value} parameter {p.name!r}"
                + (" (required)" if p.required else ""),
                name=p.name,
            )
        )
    for key in old_params.keys() - new_params.keys():
        p = old_params[key]
        changes.append(
            Change(
                kind=ChangeKind.PARAM_REMOVED,
                severity=Severity.INFO,
                detail=f"{p.location.value} parameter {p.name!r} removed",
                name=p.name,
            )
        )
    for key in old_params.keys() & new_params.keys():
        o, n = old_params[key], new_params[key]
        diffs = []
        if o.required != n.required:
            diffs.append("now required" if n.required else "now optional")
        if primary_type(o.json_schema) != primary_type(n.json_schema):
            diffs.append(
                f"type {primary_type(o.json_schema)} -> {primary_type(n.json_schema)}"
            )
        if diffs:
            changes.append(
                Change(
                    kind=ChangeKind.PARAM_CHANGED,
                    severity=Severity.INFO,
                    detail=f"{n.location.value} parameter {n.name!r}: {', '.join(diffs)}",
                    name=n.name,
                )
            )
    return changes


_MAX_FIELD_DEPTH: Final = 8
_MAX_FIELDS: Final = 2_000
_BRANCH_KEYS: Final = ("oneOf", "anyOf", "allOf")


class _Field:
    """One request-body field: a property path inside the body schema."""

    __slots__ = ("read_only", "required")

    def __init__(self, required: bool, read_only: bool) -> None:
        self.required = required
        self.read_only = read_only


def _field_name(path: tuple[str, ...]) -> str:
    """``("user", "role")`` -> ``user.role``; array items are ``[]``."""
    out = ""
    for token in path:
        out += "[]" if token == "[]" else (f".{token}" if out else token)
    return out


def _flatten_fields(
    schema: Any, prefix: tuple[str, ...], out: dict[tuple[str, ...], _Field], depth: int
) -> None:
    """Collect every property path of ``schema`` (nested objects, array items,
    every ``oneOf``/``anyOf``/``allOf`` branch), bounded in depth and count."""
    if (
        not isinstance(schema, dict)
        or depth > _MAX_FIELD_DEPTH
        or len(out) >= _MAX_FIELDS
    ):
        return
    required = set(required_names(schema))
    for name, prop in object_properties(schema).items():
        if len(out) >= _MAX_FIELDS:
            return
        path = (*prefix, name)
        existing = out.get(path)
        field = _Field(name in required, prop.get("readOnly") is True)
        if existing is not None:  # same field in several branches
            field.required = field.required and existing.required
            field.read_only = field.read_only and existing.read_only
        out[path] = field
        _flatten_fields(prop, path, out, depth + 1)
    items = schema.get("items")
    if isinstance(items, dict):
        _flatten_fields(items, (*prefix, "[]"), out, depth + 1)
    additional = schema.get("additionalProperties")
    if isinstance(additional, dict):
        _flatten_fields(additional, (*prefix, "*"), out, depth + 1)
    for key in _BRANCH_KEYS:
        branches = schema.get(key)
        for branch in branches if isinstance(branches, list) else []:
            _flatten_fields(branch, prefix, out, depth + 1)


def _body_fields(endpoint: Endpoint) -> dict[tuple[str, ...], _Field]:
    """Every request field, top-level and nested (GraphQL ``input:`` objects,
    ``{"user": {...}}`` wrappers, JSON:API ``data.attributes``, union branches)."""
    if endpoint.graphql is not None:
        schema: Any = endpoint.graphql.variables_schema
    elif endpoint.request_body is not None:
        schema = endpoint.request_body.json_schema
    else:
        return {}
    out: dict[tuple[str, ...], _Field] = {}
    _flatten_fields(schema, (), out, 0)
    return out


def _privileged_subtrees(added: set[tuple[str, ...]]) -> set[tuple[str, ...]]:
    """Paths that are, or contain, an added field with a privilege-like name."""
    marked: set[tuple[str, ...]] = set()
    for path in added:
        if path[-1] not in ("[]", "*") and _privileged(path[-1]):
            marked.update(path[:end] for end in range(1, len(path) + 1))
    return marked


def _body_changes(old: Endpoint, new: Endpoint) -> list[Change]:
    changes: list[Change] = []
    ob, nb = old.request_body, new.request_body
    if ob is None and nb is not None:
        changes.append(
            Change(
                kind=ChangeKind.BODY_ADDED,
                severity=Severity.LOW,
                detail=f"request body added ({nb.media_type})",
            )
        )
    elif ob is not None and nb is None:
        changes.append(
            Change(
                kind=ChangeKind.BODY_REMOVED,
                severity=Severity.INFO,
                detail="request body removed",
            )
        )
    elif ob is not None and nb is not None and ob.media_type != nb.media_type:
        changes.append(
            Change(
                kind=ChangeKind.BODY_MEDIA_TYPE_CHANGED,
                severity=Severity.INFO,
                detail=f"request body media type {ob.media_type} -> {nb.media_type}",
            )
        )
    old_fields, new_fields = _body_fields(old), _body_fields(new)
    added = {
        path
        for path in new_fields.keys() - old_fields.keys()
        if not new_fields[path].read_only
    }
    # Report the topmost new field of each new subtree; a privilege-like name
    # anywhere inside it (``settings.isAdmin``) raises its severity.
    privileged = _privileged_subtrees(added)
    for path in sorted(added):
        if path[:-1] in added:
            continue
        name = _field_name(path)
        changes.append(
            Change(
                kind=ChangeKind.BODY_FIELD_ADDED,
                severity=Severity.MEDIUM if path in privileged else Severity.LOW,
                detail=f"new request field {name!r}"
                + (" (required)" if new_fields[path].required else ""),
                name=name,
            )
        )
    removed = old_fields.keys() - new_fields.keys()
    for path in sorted(removed):
        if path[:-1] in removed:
            continue
        name = _field_name(path)
        changes.append(
            Change(
                kind=ChangeKind.BODY_FIELD_REMOVED,
                severity=Severity.INFO,
                detail=f"request field {name!r} removed",
                name=name,
            )
        )
    return changes


def _endpoint_changes(
    old: Endpoint,
    new: Endpoint,
    old_schemes: dict[str, SecurityScheme],
    new_schemes: dict[str, SecurityScheme],
) -> list[Change]:
    changes = _security_changes(old, new, old_schemes, new_schemes)
    changes += _param_changes(old, new)
    changes += _body_changes(old, new)
    if set(old.response_codes) != set(new.response_codes):
        added = sorted(set(new.response_codes) - set(old.response_codes))
        removed = sorted(set(old.response_codes) - set(new.response_codes))
        changes.append(
            Change(
                kind=ChangeKind.RESPONSES_CHANGED,
                severity=Severity.INFO,
                detail=f"response codes changed (added: {', '.join(added) or '-'}; removed: {', '.join(removed) or '-'})",
            )
        )
    if not old.deprecated and new.deprecated:
        changes.append(
            Change(
                kind=ChangeKind.DEPRECATED,
                severity=Severity.INFO,
                detail="endpoint deprecated",
            )
        )
    return sorted(changes, key=lambda c: (-c.severity.rank, c.kind.value, c.name or ""))


def _scheme_changes(old: ApiSurface, new: ApiSurface) -> list[Change]:
    changes: list[Change] = []
    for name in sorted(old.security_schemes.keys() - new.security_schemes.keys()):
        changes.append(
            Change(
                kind=ChangeKind.SCHEME_REMOVED,
                severity=Severity.INFO,
                detail=f"security scheme {name!r} removed",
                name=name,
            )
        )
    for name in sorted(old.security_schemes.keys() & new.security_schemes.keys()):
        o, n = old.security_schemes[name], new.security_schemes[name]
        if (o.type, o.scheme, o.location, o.param_name) != (
            n.type,
            n.scheme,
            n.location,
            n.param_name,
        ):
            weaker = _scheme_strength(n) < _scheme_strength(o)
            changes.append(
                Change(
                    kind=ChangeKind.SCHEME_CHANGED,
                    severity=Severity.HIGH if weaker else Severity.LOW,
                    detail=f"security scheme {name!r} changed from {o.type}/{o.scheme or o.location} "
                    f"to {n.type}/{n.scheme or n.location}",
                    name=name,
                )
            )
    return changes


def diff_surfaces(old: ApiSurface, new: ApiSurface) -> SurfaceDiff:
    """Compare two surfaces and classify every change by security impact.

    Pure and idempotent. Endpoints are matched with :func:`match_key`.
    """
    old_index: dict[str, Endpoint] = {}
    for ep in old.endpoints:
        old_index.setdefault(match_key(ep), ep)
    new_index: dict[str, Endpoint] = {}
    for ep in new.endpoints:
        new_index.setdefault(match_key(ep), ep)

    api_has_auth = any(ep.requires_auth for ep in old.endpoints) or bool(
        new.security_schemes
    )
    added: list[Endpoint] = []
    added_changes: list[EndpointChange] = []
    for key in sorted(new_index.keys() - old_index.keys()):
        ep = new_index[key]
        added.append(ep)
        public = api_has_auth and not ep.requires_auth
        change = Change(
            kind=ChangeKind.ENDPOINT_ADDED_PUBLIC
            if public
            else ChangeKind.ENDPOINT_ADDED,
            severity=Severity.MEDIUM if public else Severity.INFO,
            detail="new endpoint without authentication" if public else "new endpoint",
        )
        added_changes.append(
            EndpointChange(
                key=ep.key,
                method=ep.method,
                path=ep.path,
                old_path=ep.path,
                changes=[change],
            )
        )
    removed = [old_index[k] for k in sorted(old_index.keys() - new_index.keys())]

    changed: list[EndpointChange] = []
    changed_new: list[Endpoint] = []
    unchanged = 0
    for key in sorted(old_index.keys() & new_index.keys()):
        o, n = old_index[key], new_index[key]
        changes = _endpoint_changes(o, n, old.security_schemes, new.security_schemes)
        if changes:
            changed.append(
                EndpointChange(
                    key=n.key,
                    method=n.method,
                    path=n.path,
                    old_path=o.path,
                    changes=changes,
                )
            )
            changed_new.append(n)
        else:
            unchanged += 1
    order = sorted(
        range(len(changed)),
        key=lambda i: (-changed[i].max_severity.rank, changed[i].key),
    )
    return SurfaceDiff(
        added=added,
        removed=removed,
        changed=[changed[i] for i in order],
        changed_endpoints=[changed_new[i] for i in order],
        added_changes=added_changes,
        global_changes=_scheme_changes(old, new),
        unchanged_count=unchanged,
    )


__all__ = [
    "Change",
    "ChangeKind",
    "EndpointChange",
    "SurfaceDiff",
    "diff_surfaces",
    "match_key",
]
