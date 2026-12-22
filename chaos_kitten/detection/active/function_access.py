"""Function-level authorization: may an ordinary user call an admin function?

:class:`BflaCheck` sends the benign request of an administrator-only operation
as an identity without the ``admin`` role and reports a success. What is
administrator-only comes from ``auth.admin_only`` in the config, or from the
API description (an ``admin`` path segment, tag, scope or operation id).

A status code alone proves nothing, so two controls decide what is reported:

* the same request without credentials. When it returns the same data the
  operation is public or lacks authentication, which ``auth_missing`` reports;
* the same request as an identity with ``role: admin``, when there is one. When
  the administrator gets different data, the API gives each role its own view
  and nothing is reported.

In non-destructive mode a state-changing request is never replayed: only the
answer to the scan's own baseline request is looked at.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any, Final

from chaos_kitten.detection.active.access_control import (
    SAFE_METHODS,
    anonymous_control,
    mark_write,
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
from chaos_kitten.ingest.examples import name_tokens
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import with_identity

#: Words that name an administrator function on their own. ``admins`` is left
#: out: ``/teams/{id}/admins`` is a list of people.
_ADMIN_WORDS: Final = frozenset(
    {
        "admin",
        "administrator",
        "administration",
        "backoffice",
        "superadmin",
        "superuser",
        "sysadmin",
    }
)
#: Two answers at or above this similarity show the same data.
_SAME_DATA: Final = 0.9
#: APIs that refuse with HTTP 200 say so in a short body.
_REFUSED: Final = re.compile(
    r"\b(?:forbidden|unauthori[sz]ed|access[ _-]denied|permission[ _-]denied|not[ _-]allowed|"
    r"not[ _-]authori[sz]ed|insufficient[ _-](?:permissions?|scope|privileges?|role))\b",
    re.IGNORECASE,
)
_REFUSAL_CHARS: Final = 1_000


def _words(text: str) -> set[str]:
    return set(name_tokens(text))


def admin_only_reason(
    endpoint: Endpoint, patterns: Sequence[str]
) -> tuple[str, bool] | None:
    """Why ``endpoint`` is for administrators, and whether the config says so."""
    from chaos_kitten.planning.planner import matches_endpoint_pattern

    for pattern in patterns:
        if matches_endpoint_pattern(endpoint, pattern):
            return f"auth.admin_only has {pattern!r}", True
    for segment in endpoint.path.split("/"):
        if not segment.startswith("{") and _words(segment) & _ADMIN_WORDS:
            return f"its path has {segment!r}", False
    for requirement in endpoint.security_requirements or []:
        for scopes in requirement.values():
            for scope in scopes:
                if _words(scope) & _ADMIN_WORDS:
                    return f"it needs the scope {scope!r}", False
    for tag in endpoint.tags:
        if _words(tag) & _ADMIN_WORDS:
            return f"it is tagged {tag!r}", False
    first = name_tokens(endpoint.operation_id or "")[:1]
    if first and first[0] in _ADMIN_WORDS:
        return f"its operation is called {endpoint.operation_id!r}", False
    return None


def _refused_in_body(text: str) -> bool:
    """A 2xx answer that says no: ``{"error": "forbidden"}``."""
    if len(text) > _REFUSAL_CHARS:
        return False
    try:
        data: Any = json.loads(text)
    except (ValueError, RecursionError):
        return _REFUSED.search(text) is not None
    if not isinstance(data, dict):
        return False
    if data.get("success") is False or data.get("ok") is False:
        return True
    said = " ".join(
        str(data.get(key)) for key in ("error", "message", "detail", "code", "status")
    )
    return _REFUSED.search(said) is not None


class BflaCheck(ActiveCheck):
    id = "bfla"
    name = "Broken Function Level Authorization"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        return point is None and endpoint.graphql is None

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        auth = ctx.config.auth
        found = admin_only_reason(endpoint, auth.admin_only)
        user = ctx.ordinary_identity()
        if found is None or user is None:
            return []
        reason, declared = found
        base = case.base_request
        unsafe = base.method.upper() not in SAFE_METHODS
        may_replay = not unsafe or ctx.config.safety.destructive_mode

        baseline = ctx.baseline(case.endpoint_key)
        if user == base.identity:
            answer = baseline
        elif may_replay:
            answer = await ctx.send(mark_write(with_identity(base, user), unsafe))
        else:
            return []
        if answer is None or not is_success(answer):
            return []
        body = response_text(answer)
        if not body.strip() or _refused_in_body(body):
            return []

        public: bool | None = None
        anonymous: Exchange | None = None
        if may_replay:
            public, anonymous = await anonymous_control(ctx, base, body, unsafe)
        if public and (endpoint.requires_auth or not declared):
            return []  # auth_missing reports it, or it is meant to be public

        admin = ctx.admin_identity()
        confirmed = False
        exchanges = [answer]
        if admin is not None and may_replay:
            as_admin = await ctx.send(mark_write(with_identity(base, admin), unsafe))
            if is_success(as_admin):
                if similarity(response_text(as_admin), body) < _SAME_DATA:
                    return []  # each role gets its own view
                confirmed = True
                exchanges.append(as_admin)

        certain = (declared or confirmed) and public is not None
        seen = [f"HTTP {response_status(answer)} as {user!r}", f"for admins: {reason}"]
        if public is False:
            seen.append(f"HTTP {response_status(anonymous)} without credentials")
        elif public:
            seen.append("the same data without credentials")
        if confirmed:
            seen.append(f"the same data as {admin!r}")
        doubt = (
            ""
            if certain
            else " The scan could not confirm that the operation is meant for administrators "
            f"only and that {user!r} is not one. Add an identity with 'role: admin', or "
            "list the operation in auth.admin_only, to settle it."
        )
        return [
            make_finding(
                rule_id="bfla.admin_function",
                title="An ordinary user can call an administrator function"
                if certain
                else "An ordinary user may be able to call an administrator function",
                severity=Severity.HIGH if certain else Severity.MEDIUM,
                confidence=Confidence.FIRM if certain else Confidence.TENTATIVE,
                description=(
                    f"The operation is for administrators ({reason}), but identity {user!r}, "
                    "which does not have the admin role, called it and got its data. The API "
                    f"checks who the caller is, not what the caller may do.{doubt}"
                ),
                evidence=Evidence(
                    summary=f"{user!r} called an administrator function and got HTTP "
                    f"{response_status(answer)} with data.",
                    matched=seen,
                    exchanges=exchanges,
                    baseline=anonymous,
                ),
                method=endpoint.method,
                path=endpoint.path,
                profile=profile,
            )
        ]


__all__ = ["BflaCheck", "admin_only_reason"]
