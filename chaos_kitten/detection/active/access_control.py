"""Endpoint-level access-control checks: missing auth, BOLA, mass assignment.

These are differential checks, not payload fuzzers:

* :class:`AuthMissingCheck` replays the benign request with no credentials and
  flags a protected endpoint that still returns a 2xx body similar to the
  authenticated baseline.
* :class:`BolaCheck` fetches the default identity's object as a second identity
  (cross-user access), or, without a second identity, enumerates adjacent ids;
  a 404 for an adjacent id is never a finding.
* :class:`MassAssignmentCheck` adds privileged properties that are absent from
  the declared schema and flags those reflected/persisted in the response.
"""

from __future__ import annotations

import json
import re
from fnmatch import fnmatchcase
from typing import Any

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    is_success,
    make_finding,
    response_text,
    similarity,
)
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.ingest.schemas import object_properties
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, JsonBody, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import with_identity, without_auth

_DEFAULT_ID_PATTERNS = ("id", "*_id", "*id", "uuid", "guid", "uid", "*_ref", "ref", "*key")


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
                        fresh_sim = similarity(response_text(unauth), response_text(fresh))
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
                                matched=[f"unauthenticated HTTP {unauth.response.status if unauth.response else '?'}"],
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
                            exchanges=[unauth],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        cwe=["CWE-306"],
                    )
                ]
        return []


class BolaCheck(ActiveCheck):
    id = "bola"
    name = "Broken Object Level Authorization"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return point is None and self._id_point(endpoint, profile) is not None

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        id_point = self._id_point(endpoint, profile)
        if id_point is None:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        if not is_success(baseline) or baseline is None:
            return []
        base_body = response_text(baseline)

        secondary = ctx.secondary_identity()
        if secondary is not None:
            other = await ctx.send(with_identity(case.base_request, secondary))
            if is_success(other) and endpoint.requires_auth:
                sim = similarity(response_text(other), base_body)
                if sim >= 0.9:
                    return [
                        make_finding(
                            rule_id="bola.cross_user",
                            title="Broken object level authorization (cross-user access)",
                            severity=Severity.HIGH,
                            confidence=Confidence.CERTAIN,
                            description=(
                                f"Identity {secondary!r} fetched the object owned by the default "
                                f"identity via {id_point.display_name!r} and received an identical "
                                f"response (similarity {sim:.2f}), so object-level authorization is "
                                "not enforced."
                            ),
                            evidence=Evidence(
                                summary=f"{secondary!r} read another user's object unchanged.",
                                matched=[f"cross-user similarity {sim:.2f}"],
                                exchanges=[other],
                                baseline=baseline,
                            ),
                            method=endpoint.method,
                            path=endpoint.path,
                            profile=profile,
                            point=id_point,
                        )
                    ]
            return []

        # No second identity: adjacent-id enumeration (tentative).
        return await self._adjacent(case, endpoint, profile, ctx, id_point, baseline, base_body)

    async def _adjacent(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        id_point: InjectionPoint,
        baseline: Exchange | None,
        base_body: str,
    ) -> list[Finding]:
        current = self._current_id(case.base_request, id_point)
        if current is None:
            return []
        distinct: list[Exchange] = []
        for delta in (-1, 1):
            neighbour = current + delta
            if neighbour < 0:
                continue
            spec = _with_id(case.base_request, id_point, str(neighbour))
            ex = await ctx.send(spec)
            if not is_success(ex):  # a 404/403 for a neighbour is correct behaviour
                continue
            if similarity(response_text(ex), base_body) < 0.98 and response_text(ex).strip():
                distinct.append(ex)
        if distinct:
            return [
                make_finding(
                    rule_id="bola.enumeration",
                    title="Possible object enumeration (BOLA)",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.TENTATIVE,
                    description=(
                        f"Adjacent values of {id_point.display_name!r} returned distinct, non-error "
                        "objects. Without a second identity, ownership cannot be proven; verify that "
                        "access to these objects is authorised."
                    ),
                    evidence=Evidence(
                        summary="Adjacent ids return distinct objects.",
                        matched=[f"neighbour HTTP {e.response.status if e.response else '?'}" for e in distinct],
                        exchanges=distinct,
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=id_point,
                )
            ]
        return []

    @staticmethod
    def _id_point(endpoint: Endpoint, profile: AttackProfile) -> InjectionPoint | None:
        patterns = tuple(profile.options.get("id_field_patterns", _DEFAULT_ID_PATTERNS))
        for location in (ParamLocation.PATH, ParamLocation.QUERY):
            for param in endpoint.params_in(location):
                norm = "_".join(name_tokens(param.name)) or param.name.lower()
                if any(fnmatchcase(norm, p.lower()) or fnmatchcase(param.name.lower(), p.lower()) for p in patterns):
                    return InjectionPoint(location=location, name=param.name, json_type=param.type)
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
        if base.destructive and not ctx.config.safety.destructive_mode:
            return []
        privileged: dict[str, Any] = dict(profile.options.get("privileged_fields", {}))
        declared = {k.lower() for k in object_properties(
            endpoint.request_body.json_schema if endpoint.request_body else {}
        )}
        candidates = {k: v for k, v in privileged.items() if k.lower() not in declared}
        if not candidates:
            return []

        baseline = ctx.baseline(case.endpoint_key)
        base_json = _parse_json(response_text(baseline))

        attack_spec = base.model_copy(deep=True)
        merged = dict(base.body.value)
        merged.update(candidates)
        attack_spec.body = JsonBody(value=merged)
        attack = await ctx.send(attack_spec)
        if attack.response is None:
            return []
        attack_json = _parse_json(attack.response.body)
        reflected = [
            name
            for name, value in candidates.items()
            if _json_has(attack_json, name, value) and not _json_has(base_json, name, value)
        ]
        if reflected:
            return [
                make_finding(
                    rule_id="mass_assignment.reflected",
                    title="Mass assignment of privileged fields",
                    severity=Severity.HIGH,
                    confidence=Confidence.FIRM,
                    description=(
                        "Privileged fields that are not part of the declared request schema "
                        f"({', '.join(reflected)}) were accepted and reflected/persisted in the "
                        "response, allowing a client to set server-controlled properties."
                    ),
                    evidence=Evidence(
                        summary=f"Privileged field(s) {', '.join(reflected)} accepted and reflected.",
                        matched=reflected,
                        exchanges=[attack],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    payload=json.dumps({k: candidates[k] for k in reflected}),
                )
            ]
        return []


# --------------------------------------------------------------------- helpers


def _with_id(request: RequestSpec, point: InjectionPoint, value: str) -> RequestSpec:
    spec = request.model_copy(deep=True)
    if point.location == ParamLocation.PATH:
        spec.path_params[point.name] = value
    else:
        spec.query = [(k, value if k == point.name else v) for k, v in spec.query]
    return spec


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


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _norm_key(key: str) -> str:
    return re.sub(r"[\s_\-.]", "", str(key)).lower()


def _json_has(obj: Any, key: str, value: Any) -> bool:
    target = _norm_key(key)
    if isinstance(obj, dict):
        for k, v in obj.items():
            if _norm_key(k) == target and _value_eq(v, value):
                return True
            if _json_has(v, key, value):
                return True
    elif isinstance(obj, list):
        return any(_json_has(item, key, value) for item in obj)
    return False


def _value_eq(found: Any, wanted: Any) -> bool:
    if found == wanted:
        return True
    return str(found).strip().lower() == str(wanted).strip().lower()


__all__ = ["AuthMissingCheck", "BolaCheck", "MassAssignmentCheck"]
