"""Endpoint misconfiguration checks: CORS, dangerous HTTP methods, rate limiting.

* :class:`CorsCheck` probes the CORS policy with an attacker ``Origin`` and the
  ``null`` origin; reflecting an arbitrary/``null`` origin together with
  ``Allow-Credentials: true`` is high severity, a wildcard without credentials is
  info. A fixed allow-list (the evil origin is not reflected) yields nothing.
  Findings are host-wide so they dedupe to one.
* :class:`HttpMethodsCheck` probes TRACE/TRACK and reports when the server
  accepts a method it should not (host-wide, low).
* :class:`RateLimitCheck` runs only at ``intensity=high`` on sensitive
  (auth-like) endpoints and reports tentatively when a short burst is never
  throttled.
"""

from __future__ import annotations

from chaos_kitten.detection.base import ActiveCheck, CheckContext, make_finding
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint

_DEFAULT_ORIGINS = ("https://ck-evil.example.com", "null")


class CorsCheck(ActiveCheck):
    id = "cors"
    name = "CORS Misconfiguration"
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
        origins = list(profile.options.get("test_origins", _DEFAULT_ORIGINS))
        for origin in origins:
            spec = _with_origin(case.base_request, origin)
            attack = await ctx.send(spec)
            response = attack.response
            if response is None:
                continue
            acao = response.header("access-control-allow-origin")
            acac = (response.header("access-control-allow-credentials") or "").strip().lower()
            if acao is None:
                continue
            credentials = acac == "true"
            reflected = acao == origin or (origin == "null" and acao == "null")
            if reflected and credentials:
                return [
                    _cors_finding(
                        "cors.reflected_origin",
                        "CORS reflects an untrusted origin with credentials",
                        Severity.HIGH,
                        Confidence.FIRM,
                        f"The server reflected the origin {origin!r} in Access-Control-Allow-Origin and "
                        "set Access-Control-Allow-Credentials: true, so any website can read "
                        "authenticated responses from this API.",
                        [f"Access-Control-Allow-Origin: {acao}", "Access-Control-Allow-Credentials: true"],
                        attack,
                        endpoint,
                        profile,
                    )
                ]
            if reflected and not credentials:
                return [
                    _cors_finding(
                        "cors.reflected_origin",
                        "CORS reflects an untrusted origin",
                        Severity.MEDIUM,
                        Confidence.FIRM,
                        f"The server reflected the untrusted origin {origin!r} without credentials, "
                        "which still exposes non-credentialed cross-origin reads.",
                        [f"Access-Control-Allow-Origin: {acao}"],
                        attack,
                        endpoint,
                        profile,
                    )
                ]
            if acao == "*":
                severity = Severity.HIGH if credentials else Severity.INFO
                return [
                    _cors_finding(
                        "cors.wildcard_origin",
                        "CORS allows any origin",
                        severity,
                        Confidence.FIRM if credentials else Confidence.TENTATIVE,
                        "Access-Control-Allow-Origin is a wildcard"
                        + (" combined with credentials (an invalid, dangerous combination)." if credentials
                           else " (acceptable only for genuinely public, non-credentialed data)."),
                        [f"Access-Control-Allow-Origin: *"],
                        attack,
                        endpoint,
                        profile,
                    )
                ]
        return []


class HttpMethodsCheck(ActiveCheck):
    id = "http_methods"
    name = "Dangerous HTTP Methods"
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
        methods = [m for m in profile.options.get("probe_methods", ["TRACE", "TRACK"]) if m in ("TRACE", "TRACK")]
        for method in methods:
            spec = case.base_request.model_copy(deep=True)
            spec.method = method
            spec.body = None
            spec.follow_redirects = False
            attack = await ctx.send(spec)
            response = attack.response
            if response is not None and 200 <= response.status < 300:
                return [
                    make_finding(
                        rule_id=f"http_methods.{method.lower()}",
                        title=f"{method} method enabled",
                        severity=Severity.LOW,
                        confidence=Confidence.FIRM,
                        description=(
                            f"The server accepted an HTTP {method} request (status {response.status}). "
                            f"{method} should be disabled; it enables cross-site tracing and leaks "
                            "request details."
                        ),
                        evidence=Evidence(
                            summary=f"{method} accepted with status {response.status}.",
                            matched=[f"{method} -> {response.status}"],
                            exchanges=[attack],
                            baseline=ctx.baseline(case.endpoint_key),
                        ),
                        method=None,
                        path=None,
                        profile=profile,
                    )
                ]
        return []


class RateLimitCheck(ActiveCheck):
    id = "rate_limit"
    name = "Missing Rate Limiting"
    scope = "endpoint"

    def applies_to(
        self, endpoint: Endpoint, point: InjectionPoint | None, profile: AttackProfile
    ) -> bool:
        if point is not None:
            return False
        from fnmatch import fnmatchcase

        patterns = profile.targets.paths or ["*login*", "*auth*", "*token*"]
        path = endpoint.path.lower()
        return any(fnmatchcase(path, p.lower()) for p in patterns)

    async def run(
        self,
        case: AttackCase,
        endpoint: Endpoint,
        profile: AttackProfile,
        ctx: CheckContext,
    ) -> list[Finding]:
        if ctx.intensity != "high":
            return []
        burst = int(profile.options.get("burst", 12))
        specs = [case.base_request.model_copy(deep=True) for _ in range(burst)]
        exchanges = await ctx.burst(specs)
        responded = [e for e in exchanges if e.response is not None]
        if not responded:
            return []
        throttled = any(
            e.response is not None
            and (e.response.status in (429, 503) or e.response.header("retry-after"))
            for e in responded
        )
        if not throttled:
            return [
                make_finding(
                    rule_id="rate_limit.missing",
                    title="Missing rate limiting on a sensitive endpoint",
                    severity=Severity.LOW,
                    confidence=Confidence.TENTATIVE,
                    description=(
                        f"A burst of {len(responded)} requests to this sensitive endpoint was never "
                        "throttled (no 429/503 and no Retry-After), suggesting there is no rate limit "
                        "to slow brute-force or abuse. Confirm manually."
                    ),
                    evidence=Evidence(
                        summary=f"{len(responded)} rapid requests, none throttled.",
                        matched=[f"statuses: {sorted({e.response.status for e in responded if e.response})}"],
                        exchanges=responded[:1],
                        baseline=ctx.baseline(case.endpoint_key),
                    ),
                    method=endpoint.method,
                    path=endpoint.path,
                    profile=profile,
                )
            ]
        return []


def _with_origin(request: RequestSpec, origin: str) -> RequestSpec:
    spec = request.model_copy(deep=True)
    spec.headers = {k: v for k, v in spec.headers.items() if k.lower() != "origin"}
    spec.headers["Origin"] = origin
    spec.follow_redirects = False
    return spec


def _cors_finding(
    rule_id: str,
    title: str,
    severity: Severity,
    confidence: Confidence,
    description: str,
    matched: list[str],
    attack: Exchange,
    endpoint: Endpoint,
    profile: AttackProfile,
) -> Finding:
    return make_finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        description=description,
        evidence=Evidence(summary=description.split(".")[0] + ".", matched=matched, exchanges=[attack]),
        method=None,
        path=None,
        profile=profile,
    )


__all__ = ["CorsCheck", "HttpMethodsCheck", "RateLimitCheck"]
