"""URL-targeting checks: open redirect and SSRF.

* :class:`OpenRedirectCheck` injects a canary destination into URL-like fields,
  sends with redirects disabled, and resolves the ``Location`` header against
  the request URL **the way a browser does** (backslashes as slashes,
  scheme-relative and missing-slash forms, userinfo, percent-encoded hosts). It
  fires only when the browser would navigate to the canary host (or one of its
  subdomains); a same-origin redirect that merely *mentions* the canary — a
  login bounce ``/signin?next=https%3A%2F%2Fck-redirect...`` or an allowlist
  error page quoting the rejected target — is not an open redirect. The canary
  is a reserved example host, so nothing is ever redirected at a real third
  party.
* :class:`SsrfCheck` injects internal/cloud-metadata URLs and raises a
  *tentative* finding only when a 2xx response contains content that a
  metadata service *returns* (IAM credential JSON, an IMDS directory listing,
  the GCP/Azure "metadata header required" errors) — never a fragment of the
  request URL. Reflections of the injected URL (raw, JSON-, HTML- or
  URL-encoded) are removed before matching, so webhook/callback APIs that store
  and echo the URL, and SSRF defences whose error quotes it, are not flagged.
  Chaos Kitten runs no out-of-band collaborator, so blind SSRF is never asserted.
"""

from __future__ import annotations

import re
from typing import Final
from urllib.parse import unquote, urlsplit

from chaos_kitten.detection.active.differential import strip_reflections
from chaos_kitten.detection.base import (
    ActiveCheck,
    CheckContext,
    effective_text,
    make_finding,
    payload_text,
)
from chaos_kitten.models.attack import AttackCase
from chaos_kitten.models.common import Confidence
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.planning.requests import inject

_REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})
_DEFAULT_CANARY: Final = "ck-redirect.example.com"

# ----------------------------------------------------------- browser resolution

_SCHEME_RE: Final = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]{0,31}):")
#: WHATWG "special" schemes: their URLs have a host and treat ``\`` as ``/``.
_SPECIAL_SCHEMES: Final = frozenset({"http", "https", "ws", "wss", "ftp"})
_C0_AND_SPACE: Final = "".join(chr(i) for i in range(0x21))
_MAX_LOCATION: Final = 8192


def browser_redirect_host(location: str, request_url: str) -> str | None:
    """The host a browser navigates to when following ``location`` from ``request_url``.

    Implements the parts of the WHATWG URL parser that decide the host of a
    ``Location`` header: leading/trailing C0 controls and spaces are stripped
    and tabs/newlines removed; for special schemes ``\\`` is a ``/``;
    ``//host``, ``\\\\host``, ``///host`` are scheme-relative; ``https:/host``
    (and ``https:host``) switch to ``host`` only when the scheme differs from
    the current page's; userinfo before the last ``@`` is dropped; the host is
    percent-decoded and lower-cased. Relative references (path, query,
    fragment) keep the current host. Non-special schemes (``javascript:``,
    ``data:``) return ``None`` — they are not a navigation to another host.
    """
    loc = location[:_MAX_LOCATION].strip(_C0_AND_SPACE)
    loc = loc.replace("\t", "").replace("\n", "").replace("\r", "")
    base = urlsplit(request_url)
    base_scheme = (base.scheme or "http").lower()
    base_host = (base.hostname or "").lower()
    match = _SCHEME_RE.match(loc)
    if match is not None:
        scheme = match.group(1).lower()
        if scheme not in _SPECIAL_SCHEMES:
            return None
        rest = loc[match.end() :].replace("\\", "/")
        if scheme == base_scheme and not rest.startswith("//"):
            return base_host  # "https:/x" from an https page is the path "/x"
        authority = rest.lstrip("/")
    else:
        rest = loc.replace("\\", "/") if base_scheme in _SPECIAL_SCHEMES else loc
        if not rest.startswith("//"):
            return base_host  # path-, query- or fragment-relative: same origin
        authority = rest.lstrip("/")
    authority = re.split(r"[/?#]", authority, maxsplit=1)[0]
    host = authority.rsplit("@", 1)[-1]
    if host.startswith("["):
        end = host.find("]")
        host = host[1:end] if end > 0 else host[1:]
    else:
        host = host.split(":", 1)[0]
    host = unquote(host).strip().lower().rstrip(".")
    return host or None


def _is_canary(host: str | None, canaries: set[str]) -> str | None:
    if not host:
        return None
    for canary in canaries:
        if host == canary or host.endswith("." + canary):
            return canary
    return None


def _canary_hosts(profile: AttackProfile, target_host: str) -> set[str]:
    """Hosts the profile's payloads point a browser at (never the target itself)."""
    probe_base = "http://ck-origin.invalid/"
    hosts = {_DEFAULT_CANARY}
    for payload in profile.payloads:
        host = browser_redirect_host(payload_text(payload.value), probe_base)
        if host and host != "ck-origin.invalid":
            hosts.add(host)
    hosts.discard(target_host)
    hosts.discard("")
    return hosts


def _request_url(exchange: Exchange, fallback: str) -> str:
    if exchange.request is not None and exchange.request.url:
        return exchange.request.url
    return fallback


class OpenRedirectCheck(ActiveCheck):
    id = "open_redirect"
    name = "Open Redirect"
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
        fallback_url = ctx.config.target.base_url
        target_host = (urlsplit(fallback_url).hostname or "").lower()
        canaries = _canary_hosts(profile, target_host)
        base_canary: str | None = None
        if baseline is not None and baseline.response is not None:
            base_location = baseline.response.header("location") or ""
            if base_location:
                base_canary = _is_canary(
                    browser_redirect_host(
                        base_location, _request_url(baseline, fallback_url)
                    ),
                    canaries,
                )
        payloads = [payload_text(p.value) for p in profile.payloads] or [
            f"https://{_DEFAULT_CANARY}/"
        ]
        for value in payloads[: ctx.max_payloads()]:
            spec = inject(case.base_request, point, value).model_copy(
                update={"follow_redirects": False}
            )
            attack = await ctx.send(spec)
            response = attack.response
            if response is None or response.status not in _REDIRECT_STATUSES:
                continue
            location = response.header("location") or ""
            host = browser_redirect_host(location, _request_url(attack, fallback_url))
            canary = _is_canary(host, canaries)
            if canary is None or canary == base_canary:
                continue
            return [
                make_finding(
                    rule_id="open_redirect.location",
                    title="Open redirect",
                    severity=profile.severity,
                    confidence=Confidence.FIRM,
                    description=(
                        f"A canary URL injected into {point.display_name!r} controls the "
                        f"destination of a {response.status} redirect ({location[:200]!r}): a "
                        f"browser following it navigates to {host!r}, so the server will "
                        "redirect users to an attacker-controlled site."
                    ),
                    evidence=Evidence(
                        summary=f"Location header sends the browser to canary host {host!r}.",
                        matched=[f"Location: {location[:120]}"],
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


# ---------------------------------------------------------------------- SSRF

#: Response text scanned for metadata signatures (head of the body).
_SSRF_SCAN_CAP: Final = 256 * 1024

#: Content that cloud metadata services *return*. None of it is part of a
#: metadata URL, so an endpoint that echoes the submitted URL cannot match.
_SSRF_SIGNATURES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("AWS IAM role credentials", re.compile(r"\"AccessKeyId\"\s{0,8}:")),
    ("AWS IAM role credentials", re.compile(r"\"SecretAccessKey\"\s{0,8}:")),
    (
        "GCP metadata server",
        re.compile(r"Missing Metadata-Flavor:\s{0,4}Google header", re.I),
    ),
    ("Azure IMDS", re.compile(r"Required metadata header not specified", re.I)),
    ("Azure IMDS", re.compile(r"\"azEnvironment\"\s{0,8}:")),
)
#: Entries of the AWS IMDS ``/latest/meta-data/`` directory listing. A listing
#: is recognised when several distinct entries appear as standalone tokens.
_IMDS_LISTING: Final = re.compile(
    r"(?<![\w/.-])(ami-id|ami-launch-index|ami-manifest-path|block-device-mapping/|"
    r"instance-action|instance-id|instance-type|local-hostname|local-ipv4|"
    r"public-keys/|reservation-id|security-groups)(?![\w/.-])"
)
_IMDS_MIN_ENTRIES: Final = 3


def ssrf_signatures(body: str) -> list[str]:
    """Metadata-service content in ``body`` (labels with the matched text)."""
    text = body[:_SSRF_SCAN_CAP]
    # Fetched content is often relayed inside a JSON string: undo the escapes
    # that would glue the listing's entries together ("ami-id\ninstance-id").
    for escaped, plain in (
        ("\\n", "\n"),
        ("\\r", "\r"),
        ("\\t", "\t"),
        ("\\/", "/"),
        ('\\"', '"'),
    ):
        text = text.replace(escaped, plain)
    hits: list[str] = []
    for label, pattern in _SSRF_SIGNATURES:
        match = pattern.search(text)
        if match is not None:
            hits.append(f"{label}: {match.group(0)}")
    entries = {m.group(1) for m in _IMDS_LISTING.finditer(text)}
    if len(entries) >= _IMDS_MIN_ENTRIES:
        hits.append("AWS IMDS listing: " + ", ".join(sorted(entries)[:6]))
    return hits


class SsrfCheck(ActiveCheck):
    id = "ssrf"
    name = "Server-Side Request Forgery"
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
        base_body = effective_text(baseline)
        base_labels = {h.split(":", 1)[0] for h in ssrf_signatures(base_body)}
        payloads = [payload_text(p.value) for p in profile.payloads] or [
            "http://169.254.169.254/latest/meta-data/"
        ]
        for value in payloads[: ctx.max_payloads()]:
            attack = await ctx.send(inject(case.base_request, point, value))
            response = attack.response
            if response is None or not 200 <= response.status < 300:
                continue
            body = strip_reflections(
                effective_text(attack)[: _SSRF_SCAN_CAP * 2], (value,)
            )
            hits = [
                h
                for h in ssrf_signatures(body)
                if h.split(":", 1)[0] not in base_labels and not ssrf_signatures(value)
            ]
            if hits:
                return [
                    make_finding(
                        rule_id="ssrf.metadata",
                        title="Server-side request forgery (metadata signature)",
                        severity=profile.severity,
                        confidence=Confidence.TENTATIVE,
                        description=(
                            f"A request to an internal/cloud-metadata URL via {point.display_name!r} "
                            "returned content that a metadata service produces (absent from the "
                            "baseline and not an echo of the submitted URL), suggesting the server "
                            "fetches attacker-supplied URLs. Confirm manually."
                        ),
                        evidence=Evidence(
                            summary="Cloud-metadata response content in a 2xx response.",
                            matched=hits[:3],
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


__all__ = ["OpenRedirectCheck", "SsrfCheck", "browser_redirect_host", "ssrf_signatures"]
