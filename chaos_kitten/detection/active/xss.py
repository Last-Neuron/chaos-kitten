"""Cross-site scripting check: a unique canary reflected or stored *unencoded* into HTML.

The oracle is deliberately strict to keep false positives near zero:

* a fresh random canary per injection point makes any reflection unambiguous
  (it cannot pre-exist in the baseline);
* the response must be HTML (``Content-Type: text/html``, or a body that sniffs
  as HTML with no declared type) — input reflected into a JSON or plain-text
  response is **not** XSS;
* the active-markup payload (with its ``<``, ``>``, ``"`` characters) must appear
  in the response **verbatim**, i.e. unencoded. A response that HTML-encodes the
  reflection (``&lt;...&gt;``) or JSON-escapes it (``\\u003c``) does not match.

Two variants share that oracle:

* **reflected** (``xss.reflected``) — the canary comes back in the response to
  the injecting request;
* **stored** (``xss.stored``) — for a write (``POST``/``PUT``/``PATCH``) whose
  payloads were accepted, the check then reads the pages that display the
  stored data: the ``Location`` of a ``201 Created`` (same origin only) and the
  sibling ``GET`` endpoints of the same resource in the API surface (the same
  path, its parent collection, or the created item ``…/{id}`` filled from the
  response). A canary found unencoded in one of those HTML pages — and absent
  from that page's baseline — is stored XSS. Only safe ``GET`` requests are
  added; at most :data:`_MAX_FOLLOW_UPS` per injection point.
"""

from __future__ import annotations

import json
import re
from typing import Any, Final
from urllib.parse import urljoin, urlsplit

from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import build_baseline_request, inject

#: Literal placeholder used in the profile payloads; replaced by a live canary.
_PLACEHOLDER = "ck1337xss"

#: Markup payload templates. ``{c}`` is the canary; each carries at least one
#: unencoded structural character so a verbatim reflection proves unencoded HTML.
_TEMPLATES: tuple[str, ...] = (
    "<{c}>",
    '"><svg onload={c}>',
    "<img src=x onerror={c}>",
    "'><script>{c}</script>",
    '"><script>{c}</script>',
)


_WRITE_METHODS: Final = frozenset({"POST", "PUT", "PATCH"})
_CREATED_STATUSES: Final = frozenset({201, 202, 301, 302, 303, 307, 308})
#: Upper bound on the extra (GET) requests of the stored-XSS follow-up.
_MAX_FOLLOW_UPS: Final = 3
_PARAM_SEGMENT: Final = re.compile(r"^\{[^{}/]+\}$")
_ID_KEYS: Final = ("id", "uuid", "_id", "slug", "key")


def _looks_like_html(response: ResponseRecord) -> bool:
    if response.is_html:
        return True
    if response.content_type:
        return False
    head = (response.body or "")[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


def _unencoded_in_html(response: ResponseRecord | None, payload: str) -> bool:
    return (
        response is not None
        and _looks_like_html(response)
        and payload in (response.body or "")
    )


def _in_baseline(baseline: Exchange | None, payload: str) -> bool:
    return (
        baseline is not None
        and baseline.response is not None
        and payload in (baseline.response.body or "")
    )


def _created_id(response: ResponseRecord | None) -> str | None:
    """The identifier of the object a write created, read from a JSON response."""
    if response is None or not (
        response.is_json or (response.body or "").lstrip().startswith("{")
    ):
        return None
    try:
        data: Any = json.loads(response.body[:65536])
    except ValueError:
        return None
    for container in (data, data.get("data") if isinstance(data, dict) else None):
        if not isinstance(container, dict):
            continue
        for key in _ID_KEYS:
            value = container.get(key)
            if (
                isinstance(value, (str, int))
                and not isinstance(value, bool)
                and str(value).strip()
            ):
                return str(value)
    return None


def _same_origin(a: str, b: str) -> bool:
    sa, sb = urlsplit(a), urlsplit(b)
    return (sa.scheme.lower(), sa.netloc.lower()) == (
        sb.scheme.lower(),
        sb.netloc.lower(),
    )


class XssCheck(ActiveCheck):
    id = "xss"
    name = "Cross-Site Scripting"
    scope = "injection"

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        point = case.injection
        if point is None:
            return []
        baseline = ctx.baseline(case.endpoint_key)
        templates = list(_TEMPLATES)
        #: (payload, exchange) of writes the target accepted (stored-XSS candidates).
        accepted: list[tuple[str, Exchange]] = []
        for i, template in enumerate(templates[: ctx.max_payloads()]):
            canary = ctx.canary(case, i)
            payload = template.format(c=canary)
            attack = await ctx.send(inject(case.base_request, point, payload))
            response = attack.response
            if response is None:
                continue
            if response.status < 400:
                accepted.append((payload, attack))
            if not _unencoded_in_html(response, payload):
                continue
            # The unique canary cannot be in the baseline, but guard anyway.
            if _in_baseline(baseline, payload):
                continue
            return [
                make_finding(
                    rule_id="xss.reflected",
                    title="Reflected cross-site scripting",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"Input to {point.display_name!r} is reflected unencoded into an HTML "
                        f"response ({response.content_type or 'sniffed text/html'}); the active-markup "
                        "payload appears verbatim, so an attacker can inject script into the page."
                    ),
                    evidence=Evidence(
                        summary=f"Canary markup {payload!r} reflected unencoded in text/html.",
                        matched=[payload],
                        exchanges=[attack],
                        baseline=baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=point,
                    payload=payload,
                )
            ]
        if endpoint.method in _WRITE_METHODS and endpoint.graphql is None and accepted:
            stored = await self._stored(case, endpoint, profile, ctx, accepted)
            if stored is not None:
                return [stored]
        return []

    async def _stored(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
        accepted: list[tuple[str, Exchange]],
    ) -> Finding | None:
        point = case.injection
        assert point is not None
        for spec, page_baseline, label in self._follow_ups(
            case, endpoint, ctx, accepted
        ):
            page = await ctx.send(spec)
            response = page.response
            if response is None or not 200 <= response.status < 300:
                continue
            for payload, write in accepted:
                if not _unencoded_in_html(response, payload) or _in_baseline(
                    page_baseline, payload
                ):
                    continue
                return make_finding(
                    rule_id="xss.stored",
                    title="Stored cross-site scripting",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"Input written through {point.display_name!r} ({endpoint.method} "
                        f"{endpoint.path}) is stored and later served unencoded in an HTML page "
                        f"({label}); the active-markup payload appears verbatim, so script stored "
                        "by one user runs in the browser of everyone who views that page."
                    ),
                    evidence=Evidence(
                        summary=f"Canary markup {payload!r} stored and served unencoded by {label}.",
                        matched=[payload],
                        exchanges=[write, page],
                        baseline=page_baseline,
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                    point=point,
                    payload=payload,
                )
        return None

    def _follow_ups(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        ctx: CheckContext,
        accepted: list[tuple[str, Exchange]],
    ) -> list[tuple[RequestSpec, Exchange | None, str]]:
        """Safe GET requests that display what the write stored (bounded)."""
        out: list[tuple[RequestSpec, Exchange | None, str]] = []
        seen: set[str] = set()
        identity = case.base_request.identity

        # 1) Location of a created object (same origin as the write only).
        for _payload, write in accepted:
            response = write.response
            location = response.header("location") if response is not None else None
            request_url = write.request.url if write.request is not None else ""
            if (
                not location
                or response is None
                or response.status not in _CREATED_STATUSES
            ):
                continue
            if not request_url:
                continue
            url = urljoin(request_url, location.strip())
            if not _same_origin(url, request_url) or url in seen:
                continue
            seen.add(url)
            out.append(
                (
                    RequestSpec(
                        method="GET",
                        path=url,
                        identity=identity,
                        follow_redirects=False,
                    ),
                    None,
                    f"GET {urlsplit(url).path or '/'}",
                )
            )
            break

        # 2) Sibling GET endpoints of the same resource.
        write_path = endpoint.path.rstrip("/") or "/"
        segments = write_path.split("/")
        same_or_parent = {write_path}
        if len(segments) > 1 and _PARAM_SEGMENT.match(segments[-1]):
            same_or_parent.add("/".join(segments[:-1]) or "/")
        created = next(
            (cid for _p, w in accepted if (cid := _created_id(w.response)) is not None),
            None,
        )
        for candidate in ctx.surface.endpoints:
            if len(out) >= _MAX_FOLLOW_UPS:
                break
            if candidate.method != "GET" or candidate.graphql is not None:
                continue
            path = candidate.path.rstrip("/") or "/"
            child_param: str | None = None
            if path not in same_or_parent:
                rest = (
                    path[len(write_path) :] if path.startswith(write_path + "/") else ""
                )
                tail = rest.lstrip("/")
                if (
                    not tail
                    or "/" in tail
                    or not _PARAM_SEGMENT.match(tail)
                    or created is None
                ):
                    continue
                child_param = tail[1:-1]
            if candidate.key in seen:
                continue
            spec = self._get_spec(candidate, ctx)
            if spec is None:
                continue
            shared = case.base_request.path_params
            spec.path_params = {
                name: shared.get(name, value)
                for name, value in spec.path_params.items()
            }
            if child_param is not None and created is not None:
                spec.path_params[child_param] = created
            spec.follow_redirects = False
            seen.add(candidate.key)
            out.append((spec, ctx.baseline(candidate.key), candidate.key))
        return out[:_MAX_FOLLOW_UPS]

    @staticmethod
    def _get_spec(candidate: Endpoint, ctx: CheckContext) -> RequestSpec | None:
        base = ctx.baseline(candidate.key)
        if base is not None:
            return base.spec.model_copy(deep=True)
        try:
            return build_baseline_request(candidate, surface=ctx.surface)
        except Exception:  # an unbuildable endpoint is simply not a follow-up
            return None


__all__ = ["XssCheck"]
