"""Regression tests for the open-redirect and SSRF oracles (review findings).

* open redirect fires only when a *browser* following the ``Location`` header
  would land on the canary host — not when the canary merely appears in a
  same-origin login bounce, an allow-list error page or an IdP URL;
* the open-redirect profile targets URL-ish fields only (no ``*to*`` glob);
* SSRF fires on metadata-service *response content*, never on an echo of the
  submitted URL.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx
import pytest
from conftest import (
    make_config,
    make_endpoint,
    point,
    profile,
    query_value,
    request_body_json,
)

from chaos_kitten.detection.active.urls import (
    OpenRedirectCheck,
    SsrfCheck,
    browser_redirect_host,
    ssrf_signatures,
)
from chaos_kitten.detection.base import ActiveCheck, CheckContext
from chaos_kitten.http import HttpExecutor
from chaos_kitten.models.attack import AttackCase, InjectionPoint
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import JsonBody, RequestSpec
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.planner import fields_match

Handler = Callable[[httpx.Request], httpx.Response]


async def run_check(
    check: ActiveCheck,
    handler: Handler,
    *,
    endpoint: Endpoint,
    base_request: RequestSpec,
    point_: InjectionPoint,
    profile_id: str,
) -> list[Finding]:
    config = make_config()
    executor = HttpExecutor(config, transport=httpx.MockTransport(handler))
    await executor.__aenter__()
    try:
        ctx = CheckContext(
            config=config,
            surface=ApiSurface(endpoints=[endpoint]),
            send=executor.send,
            intensity="medium",
        )
        ctx.baselines[endpoint.key] = await executor.send(base_request)
        prof = profile(profile_id)
        case = AttackCase(
            id="case-fix-urls",
            profile_id=prof.id,
            check=check.id,
            endpoint_key=endpoint.key,
            injection=point_,
            base_request=base_request,
        )
        return await check.run(case, endpoint, prof, ctx)
    finally:
        await executor.aclose()


def jresp(payload: Any, status: int = 200) -> httpx.Response:
    return httpx.Response(
        status, text=json.dumps(payload), headers={"content-type": "application/json"}
    )


def redirect(location: str, status: int = 302) -> httpx.Response:
    return httpx.Response(status, headers={"location": location}, text="")


# ------------------------------------------------------- browser resolution

_PAGE = "http://target.test/login?next=x"
_HTTPS_PAGE = "https://target.test/login"


@pytest.mark.parametrize(
    ("location", "base", "host"),
    [
        ("https://ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("//ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("/\\ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("\\\\ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("///ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        (
            "https:/ck-redirect.example.com/",
            _PAGE,
            "ck-redirect.example.com",
        ),  # scheme change
        (
            "https:/ck-redirect.example.com/",
            _HTTPS_PAGE,
            "target.test",
        ),  # same scheme: a path
        (
            "https://trusted.invalid@ck-redirect.example.com/",
            _PAGE,
            "ck-redirect.example.com",
        ),
        ("  \t//ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("/\t/ck-redirect.example.com/", _PAGE, "ck-redirect.example.com"),
        ("https://ck-redirect%2Eexample.com/", _PAGE, "ck-redirect.example.com"),
        ("HTTPS://CK-REDIRECT.EXAMPLE.COM./", _PAGE, "ck-redirect.example.com"),
        ("https://[::1]:8443/", _PAGE, "::1"),
        ("/login?next=https://ck-redirect.example.com/", _PAGE, "target.test"),
        (
            "/error?msg=https%3A%2F%2Fck-redirect.example.com+is+not+allowed",
            _PAGE,
            "target.test",
        ),
        ("?next=//ck-redirect.example.com/", _PAGE, "target.test"),
        ("#//ck-redirect.example.com/", _PAGE, "target.test"),
        (
            "https://idp.test/authorize?redirect_uri=https://ck-redirect.example.com/",
            _PAGE,
            "idp.test",
        ),
        ("javascript://ck-redirect.example.com/%0aalert(1)", _PAGE, None),
        ("data:text/html,ck-redirect.example.com", _PAGE, None),
    ],
)
def test_browser_redirect_host(location: str, base: str, host: str | None) -> None:
    assert browser_redirect_host(location, base) == host


def test_browser_redirect_host_is_fast_on_a_hostile_2mib_location() -> None:
    for location in (
        "/" * 2_097_152,
        "\\" * 2_097_152,
        "@" * 2_097_152,
        " " * 2_097_152 + "//x",
    ):
        started = time.perf_counter()
        browser_redirect_host(location, _PAGE)
        assert time.perf_counter() - started < 0.5


# ------------------------------------------------------- open redirect check

_LOGIN = make_endpoint("GET", "/login")
_LOGIN_BASE = RequestSpec(
    method="GET", path="/login", query=[("next", "/home")], identity=None
)


async def _redirect_findings(handler: Handler) -> list[Finding]:
    return await run_check(
        OpenRedirectCheck(),
        handler,
        endpoint=_LOGIN,
        base_request=_LOGIN_BASE,
        point_=point("query", "next"),
        profile_id="open-redirect",
    )


async def test_open_redirect_no_fp_on_a_login_bounce_that_carries_the_value() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = query_value(request, "next") or "/"
        return redirect("/signin?return_to=" + quote(nxt, safe=""))

    assert await _redirect_findings(handler) == []


async def test_open_redirect_no_fp_on_an_allow_list_error_page() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = query_value(request, "next") or "/"
        if nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
            return redirect(nxt)
        return redirect(f"/error?reason={nxt}+is+not+an+allowed+destination")

    assert await _redirect_findings(handler) == []


async def test_open_redirect_no_fp_on_an_idp_redirect_carrying_the_value() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = query_value(request, "next") or "/"
        return redirect("https://idp.test/authorize?client_id=app&state=" + nxt)

    assert await _redirect_findings(handler) == []


@pytest.mark.parametrize(
    "accepts",
    [
        lambda v: True,  # raw: anything goes
        lambda v: v.startswith("//"),  # only the scheme-relative form slips through
        lambda v: v.startswith("/\\"),  # backslash bypass of a "starts with /" filter
        lambda v: v.startswith("https:/") and not v.startswith("https://"),
        lambda v: "@" in v,  # userinfo confusion
    ],
    ids=["raw", "scheme-relative", "backslash", "missing-slash", "userinfo"],
)
async def test_open_redirect_true_positives(accepts: Callable[[str], bool]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = query_value(request, "next") or "/"
        return redirect(nxt) if accepts(nxt) else redirect("/home")

    findings = await _redirect_findings(handler)
    assert [f.rule_id for f in findings] == ["open_redirect.location"]
    assert findings[0].confidence.value == "firm"


async def test_open_redirect_true_positive_on_a_canary_subdomain() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        nxt = query_value(request, "next") or "/"
        if nxt.startswith("https://"):
            return redirect(
                "https://www." + nxt[len("https://") :]
            )  # "canonicalising" proxy
        return redirect("/home")

    findings = await _redirect_findings(handler)
    assert [f.rule_id for f in findings] == ["open_redirect.location"]


async def test_open_redirect_no_fp_on_a_fixed_external_redirect() -> None:
    # The destination does not depend on the input (the baseline goes there too).
    assert (
        await _redirect_findings(lambda r: redirect("https://ck-redirect.example.com/"))
        == []
    )


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("token", False),
        ("total", False),
        ("photo", False),
        ("history", False),
        ("stock", False),
        ("auto", False),
        ("next", True),
        ("returnTo", True),
        ("return_to", True),
        ("redirect_uri", True),
        ("redirectUrl", True),
        ("url", True),
        ("callbackUrl", True),
        ("ReturnUrl", True),
        ("goto", True),
        ("dest", True),
        ("destination", True),
        ("continue", True),
        ("target", True),
        ("to", True),
    ],
)
def test_open_redirect_profile_targets_url_like_fields_only(
    name: str, expected: bool
) -> None:
    fields = profile("open-redirect").targets.fields
    assert fields_match(point("query", name), fields) is expected


# ------------------------------------------------------------------- SSRF

_WEBHOOK = make_endpoint("POST", "/webhooks")
_WEBHOOK_BASE = RequestSpec(
    method="POST",
    path="/webhooks",
    body=JsonBody(value={"url": "https://hooks.example.com/x"}),
    identity=None,
)


async def _ssrf_findings(handler: Handler) -> list[Finding]:
    return await run_check(
        SsrfCheck(),
        handler,
        endpoint=_WEBHOOK,
        base_request=_WEBHOOK_BASE,
        point_=point("body", "/url"),
        profile_id="ssrf",
    )


def _url(request: httpx.Request) -> str:
    return str((request_body_json(request) or {}).get("url", ""))


@pytest.mark.parametrize(
    "respond",
    [
        lambda u: jresp({"id": 7, "url": u, "status": "registered"}, 201),
        lambda u: jresp({"error": f"{u} is not an allowed destination"}, 400),
        lambda u: httpx.Response(
            200,
            text='{"url":"' + u.replace("/", "\\/") + '"}',
            headers={"content-type": "application/json"},
        ),
        lambda u: jresp({"next": quote(u, safe="")}),
        lambda u: httpx.Response(
            200,
            text="<p>Saved &lt;" + u.replace("/", "&#x2F;") + "&gt;</p>",
            headers={"content-type": "text/html"},
        ),
        # A metadata-shaped body, but only in an error response.
        lambda u: jresp(
            {"error": "fetch failed", "upstream": "ami-id\ninstance-id\nlocal-ipv4"},
            502,
        ),
    ],
    ids=[
        "echo",
        "400-echo",
        "json-escaped-echo",
        "url-encoded-echo",
        "html-escaped-echo",
        "non-2xx",
    ],
)
async def test_ssrf_no_fp_when_the_target_only_echoes_the_url(
    respond: Callable[[str], httpx.Response],
) -> None:
    assert await _ssrf_findings(lambda r: respond(_url(r))) == []


async def test_ssrf_no_fp_when_the_signature_is_already_in_the_baseline() -> None:
    docs = "Supported fields: ami-id, instance-id, local-ipv4 (see the IMDS docs)"
    assert await _ssrf_findings(lambda r: jresp({"help": docs, "url": _url(r)})) == []


@pytest.mark.parametrize(
    "fetched",
    [
        "ami-id\nami-launch-index\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\nsecurity-groups",
        json.dumps(
            {
                "Code": "Success",
                "Type": "AWS-HMAC",
                "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
                "SecretAccessKey": "example-placeholder-not-a-secret",
                "Token": "placeholder",
            }
        ),
        "Missing Metadata-Flavor:Google header.",
        json.dumps({"error": "Bad request. Required metadata header not specified"}),
    ],
    ids=["aws-imds-listing", "aws-iam-credentials", "gcp", "azure"],
)
async def test_ssrf_true_positive_on_metadata_content(fetched: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = _url(request)
        if (
            url.startswith("http://169.254.169.254/")
            or "metadata.google.internal" in url
        ):
            return jresp({"preview": fetched, "url": url})
        return jresp({"preview": "<html>ok</html>", "url": url})

    findings = await _ssrf_findings(handler)
    assert [f.rule_id for f in findings] == ["ssrf.metadata"]


@pytest.mark.parametrize(
    "unit",
    [
        "a",
        "ami-id ",
        '"AccessKeyId"' + " " * 9,
        "instance-id/",
        "Missing Metadata-Flavor:" + " " * 5,
    ],
)
def test_ssrf_signatures_are_fast_on_a_hostile_2mib_body(unit: str) -> None:
    body = unit * (2_097_152 // len(unit) + 1)
    started = time.perf_counter()
    ssrf_signatures(body)
    assert time.perf_counter() - started < 0.5
