"""Reflected XSS check: a unique canary reflected *unencoded* into HTML.

The oracle is deliberately strict to keep false positives near zero:

* a fresh random canary per injection point makes any reflection unambiguous
  (it cannot pre-exist in the baseline);
* the response must be HTML (``Content-Type: text/html``, or a body that sniffs
  as HTML with no declared type) — input reflected into a JSON or plain-text
  response is **not** XSS;
* the active-markup payload (with its ``<``, ``>``, ``"`` characters) must appear
  in the response **verbatim**, i.e. unencoded. A response that HTML-encodes the
  reflection (``&lt;...&gt;``) or JSON-escapes it (``\\u003c``) does not match.
"""

from __future__ import annotations

from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import ResponseRecord
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

#: Literal placeholder used in the profile payloads; replaced by a live canary.
_PLACEHOLDER = "ck1337xss"

#: Markup payload templates. ``{c}`` is the canary; each carries at least one
#: unencoded structural character so a verbatim reflection proves unencoded HTML.
_TEMPLATES: tuple[str, ...] = (
    "<{c}>",
    '"><svg onload={c}>',
    "<img src=x onerror={c}>",
    "'><script>{c}</script>",
    "\"><script>{c}</script>",
)


def _looks_like_html(response: ResponseRecord) -> bool:
    if response.is_html:
        return True
    if response.content_type:
        return False
    head = (response.body or "")[:512].lstrip().lower()
    return head.startswith("<!doctype html") or head.startswith("<html")


class XssCheck(ActiveCheck):
    id = "xss"
    name = "Reflected Cross-Site Scripting"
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
        for i, template in enumerate(templates[: ctx.max_payloads()]):
            canary = ctx.canary(case, i)
            payload = template.format(c=canary)
            attack = await ctx.send(inject(case.base_request, point, payload))
            response = attack.response
            if response is None:
                continue
            if not _looks_like_html(response):
                continue
            if payload not in response.body:
                continue
            # The unique canary cannot be in the baseline, but guard anyway.
            if baseline is not None and baseline.response and payload in baseline.response.body:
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
        return []


__all__ = ["XssCheck"]
