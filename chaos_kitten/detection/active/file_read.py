"""File-disclosure checks that confirm via file-content signatures.

* :class:`PathTraversalCheck` sends directory-traversal sequences for a
  well-known OS file and fires only when a signature of that file's contents
  (``root:x:0:0:``, ``[fonts]``, …) appears in the attack response and is absent
  from the benign baseline.
* :class:`XxeCheck` runs only on XML endpoints, swaps the whole request body for
  an external-entity document, and fires on a file-content signature (certain)
  or, failing that, an XML parser-error signature absent from the baseline
  (tentative). Out-of-band payloads reference reserved hosts only.
"""

from __future__ import annotations

from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    effective_text,
    make_finding,
    payload_text,
)
from chaos_kitten.detection.signatures import find_file_signatures
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RawBody, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

_XML_ERROR_SIGNATURES = (
    "DOCTYPE is prohibited",
    "external entity",
    "entity reference",
    "XMLSyntaxError",
    "SAXParseException",
    "org.xml.sax",
    "lxml.etree",
    "xmlParseEntityRef",
    "undefined entity",
    "Start tag expected",
)


class PathTraversalCheck(ActiveCheck):
    id = "path_traversal"
    name = "Path Traversal"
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
        base_labels = {h.label for h in find_file_signatures(_body(baseline))}
        payloads = [payload_text(p.value) for p in profile.payloads] or [
            "../../../../etc/passwd"
        ]
        for value in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, value))
            if attack.response is None:
                continue
            hits = [
                h
                for h in find_file_signatures(_body(attack))
                if h.label not in base_labels
            ]
            if hits:
                target = hits[0].label
                return [
                    make_finding(
                        rule_id="path_traversal.file",
                        title="Path traversal / local file disclosure",
                        severity=profile.severity,
                        confidence=Confidence.CERTAIN,
                        description=(
                            f"Injecting a traversal sequence into {point.display_name!r} returned the "
                            f"contents of {target} (signature absent from the baseline), so user input "
                            "selects arbitrary files on the server."
                        ),
                        evidence=Evidence(
                            summary=f"{target} contents disclosed via {value!r}.",
                            matched=[h.matched for h in hits],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=point,
                        payload=value,
                    )
                ]
        return []


class XxeCheck(ActiveCheck):
    id = "xxe"
    name = "XML External Entity Injection"
    scope = "injection"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        if point is None or point.location != ParamLocation.BODY or point.name != "":
            return False
        body = endpoint.request_body
        return body is not None and body.is_xml

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        baseline = ctx.baseline(case.endpoint_key)
        base_files = {h.label for h in find_file_signatures(_body(baseline))}
        media = (
            endpoint.request_body.media_type
            if endpoint.request_body
            else "application/xml"
        )
        payloads = [p for p in profile.payloads if not p.destructive] or []
        for payload in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(
                _xml_request(case.base_request, str(payload.value), media)
            )
            if attack.response is None:
                continue
            body = attack.response.body
            files = [h for h in find_file_signatures(body) if h.label not in base_files]
            if files:
                target = files[0].label
                return [
                    make_finding(
                        rule_id="xxe.file",
                        title="XML external entity (XXE) file disclosure",
                        severity=profile.severity,
                        confidence=Confidence.CERTAIN,
                        description=(
                            f"An external entity declared in the XML body read {target} and the "
                            "contents appeared in the response (absent from the baseline)."
                        ),
                        evidence=Evidence(
                            summary=f"{target} disclosed via an XML external entity.",
                            matched=[h.matched for h in files],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=case.injection,
                        payload=str(payload.value)[:200],
                    )
                ]
        # Weaker signal: an XML parser error that reveals entity handling.
        for payload in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(
                _xml_request(case.base_request, str(payload.value), media)
            )
            body = attack.response.body if attack.response else ""
            if _xml_error(body) and not _xml_error(_body(baseline)):
                return [
                    make_finding(
                        rule_id="xxe.error",
                        title="XML external entity (XXE) parser error",
                        severity=profile.severity,
                        confidence=Confidence.TENTATIVE,
                        description=(
                            "The XML parser emitted an entity-related error for an external-entity "
                            "payload, suggesting external entities are processed. Confirm manually."
                        ),
                        evidence=Evidence(
                            summary="XML parser error for an external-entity document.",
                            matched=[
                                s
                                for s in _XML_ERROR_SIGNATURES
                                if s.lower() in body.lower()
                            ][:3],
                            exchanges=[attack],
                            baseline=baseline,
                        ),
                        method=endpoint.method,
                        path=endpoint.path,
                        profile=profile,
                        point=case.injection,
                        payload=str(payload.value)[:200],
                    )
                ]
        return []


def _body(exchange: Exchange | None) -> str:
    return effective_text(exchange)


def _xml_error(text: str) -> bool:
    low = text.lower()
    return any(sig.lower() in low for sig in _XML_ERROR_SIGNATURES)


def _xml_request(base: RequestSpec, xml: str, media: str) -> RequestSpec:
    spec = base.model_copy(deep=True)
    spec.body = RawBody(content=xml, content_type=media)
    spec.headers = {
        k: v for k, v in spec.headers.items() if k.lower() != "content-type"
    }
    spec.headers["Content-Type"] = media
    return spec


__all__ = ["PathTraversalCheck", "XxeCheck"]
