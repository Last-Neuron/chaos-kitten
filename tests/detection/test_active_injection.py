"""Oracle tests for the injection-scoped active checks.

Each check is proven to fire on a genuinely vulnerable mock (true positive) and
to stay silent on the benign / reflecting controls a security tool must not flag
(false positive). All requests go through the real HttpExecutor via a
``MockTransport`` so encoding is realistic.
"""

from __future__ import annotations

import html
import json
import re
from types import SimpleNamespace

import httpx
from conftest import (
    FakeTarget,
    html_response,
    json_response,
    make_endpoint,
    point,
    profile,
    query_value,
    request_body_json,
    run_active,
    text_response,
)

from chaos_kitten.detection.active.file_read import PathTraversalCheck, XxeCheck
from chaos_kitten.detection.active.injection_markers import (
    _SSTI_SYNTAXES,
    CommandInjectionCheck,
    SstiCheck,
    _operands,
)
from chaos_kitten.detection.active.nosqli import NosqliCheck
from chaos_kitten.detection.active.sqli import SqliCheck
from chaos_kitten.detection.active.urls import OpenRedirectCheck, SsrfCheck
from chaos_kitten.detection.active.xss import XssCheck
from chaos_kitten.models.http import JsonBody, RawBody, RequestSpec

MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds to your "
    'MySQL server version for the right syntax near "\'"'
)


# --------------------------------------------------------------------------- SQLi


class TestSqliErrorBased:
    def _endpoint(self):
        return make_endpoint("GET", "/api/search")

    def _base(self):
        return RequestSpec(method="GET", path="/api/search", query=[("q", "cats")])

    async def test_true_positive(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            q = query_value(request, "q") or ""
            if "'" in q or '"' in q:
                return text_response(MYSQL_ERROR, status=500)
            return json_response({"results": ["cat food", "cat toys"]})

        findings = await run_active(
            SqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._endpoint(),
            base_request=self._base(),
            point=point("query", "q"),
            profile=profile("sqli"),
        )
        assert [f.rule_id for f in findings] == ["sqli.error"]
        assert findings[0].severity.value == profile("sqli").severity.value

    async def test_no_fp_when_error_also_in_baseline(self) -> None:
        # The endpoint always emits the DB error (benign and attack alike).
        def handler(request: httpx.Request) -> httpx.Response:
            return text_response(MYSQL_ERROR, status=500)

        findings = await run_active(
            SqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._endpoint(),
            base_request=self._base(),
            point=point("query", "q"),
            profile=profile("sqli"),
        )
        assert findings == []

    async def test_no_fp_on_500_without_signature(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            q = query_value(request, "q") or ""
            if "'" in q or '"' in q:
                return text_response("Internal Server Error", status=500)
            return json_response({"results": []})

        findings = await run_active(
            SqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._endpoint(),
            base_request=self._base(),
            point=point("query", "q"),
            profile=profile("sqli"),
        )
        assert findings == []


class TestSqliBoolean:
    async def test_true_positive_auth_bypass(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            user = str(body.get("username", ""))
            if "1'='1" in user:
                return json_response({"token": "sess-abc", "user": "admin"})
            return json_response({"error": "invalid credentials"}, status=401)

        findings = await run_active(
            SqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST",
                path="/api/login",
                body=JsonBody(value={"username": "alice", "password": "x"}),
            ),
            point=point("body", "/username"),
            profile=profile("sqli"),
        )
        assert [f.rule_id for f in findings] == ["sqli.boolean"]

    async def test_no_fp_on_unstable_baseline(self) -> None:
        counter = {"n": 0}

        def handler(request: httpx.Request) -> httpx.Response:
            counter["n"] += 1
            # Every response differs, so the baseline is never stable.
            return json_response(
                {"nonce": counter["n"], "items": list(range(counter["n"]))}
            )

        findings = await run_active(
            SqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST",
                path="/api/login",
                body=JsonBody(value={"username": "alice", "password": "x"}),
            ),
            point=point("body", "/username"),
            profile=profile("sqli"),
        )
        assert findings == []


# ---------------------------------------------------------------------------- XSS


class TestXss:
    def _ep(self):
        return make_endpoint("GET", "/api/greet")

    def _base(self):
        return RequestSpec(method="GET", path="/api/greet", query=[("name", "world")])

    async def test_true_positive_reflected_html(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            return html_response(f"<html><body><p>Hello {name}</p></body></html>")

        findings = await run_active(
            XssCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._ep(),
            base_request=self._base(),
            point=point("query", "name"),
            profile=profile("xss"),
        )
        assert [f.rule_id for f in findings] == ["xss.reflected"]

    async def test_no_fp_when_reflected_in_json(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            return json_response({"greeting": name})  # echoed, but not text/html

        findings = await run_active(
            XssCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._ep(),
            base_request=self._base(),
            point=point("query", "name"),
            profile=profile("xss"),
        )
        assert findings == []

    async def test_no_fp_when_html_encoded(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            return html_response(f"<p>Hello {html.escape(name)}</p>")

        findings = await run_active(
            XssCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._ep(),
            base_request=self._base(),
            point=point("query", "name"),
            profile=profile("xss"),
        )
        assert findings == []


# ------------------------------------------------------------------- cmd / SSTI


class TestCommandInjection:
    def _base(self):
        return RequestSpec(
            method="GET", path="/api/ping", query=[("host", "example.com")]
        )

    async def test_true_positive_marker(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = query_value(request, "host") or ""
            m = re.search(r"\$\(\((\d+)\*(\d+)\)\)", host)
            if m:  # a real shell evaluates the arithmetic
                product = int(m.group(1)) * int(m.group(2))
                return text_response(f"PING ck{product}qz (0% loss)")
            return text_response("PING example.com (0% loss)")

        findings = await run_active(
            CommandInjectionCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/ping"),
            base_request=self._base(),
            point=point("query", "host"),
            profile=profile("command-injection"),
        )
        assert [f.rule_id for f in findings] == ["command_injection.marker"]

    async def test_no_fp_when_payload_only_reflected(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            host = query_value(request, "host") or ""
            return text_response(
                f"cannot resolve host: {host}"
            )  # echoes, never evaluates

        findings = await run_active(
            CommandInjectionCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/ping"),
            base_request=self._base(),
            point=point("query", "host"),
            profile=profile("command-injection"),
        )
        assert findings == []


class TestSsti:
    def _base(self):
        return RequestSpec(method="GET", path="/api/greet", query=[("name", "world")])

    async def test_true_positive_product(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            m = re.search(r"(\d+)\*(\d+)", name)
            if m and ("{" in name or "$" in name or "<%" in name or "@(" in name):
                product = int(m.group(1)) * int(m.group(2))
                return html_response(f"<p>Hello {product}</p>")  # template evaluated
            return html_response(f"<p>Hello {name}</p>")

        findings = await run_active(
            SstiCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/greet"),
            base_request=self._base(),
            point=point("query", "name"),
            profile=profile("ssti"),
        )
        assert [f.rule_id for f in findings] == ["ssti.evaluated"]

    async def test_no_fp_when_product_present_in_baseline(self) -> None:
        # Bake every candidate product into the baseline: the product is not new,
        # so it cannot be attributed to evaluation.
        case = SimpleNamespace(id="case-test")
        products = {str(_operands(case, i)[2]) for i in range(len(_SSTI_SYNTAXES))}
        baked = "<p>totals: " + " ".join(sorted(products)) + "</p>"

        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            m = re.search(r"(\d+)\*(\d+)", name)
            if m:
                product = int(m.group(1)) * int(m.group(2))
                return html_response(f"{baked}<p>{product}</p>")
            return html_response(baked)

        findings = await run_active(
            SstiCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/greet"),
            base_request=self._base(),
            point=point("query", "name"),
            profile=profile("ssti"),
        )
        assert findings == []


# ----------------------------------------------------------------- file / XXE


class TestPathTraversal:
    async def test_true_positive(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            name = query_value(request, "name") or ""
            if "passwd" in name or "../" in name or "..%2f" in name.lower():
                return text_response(
                    "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin"
                )
            return text_response("report body")

        findings = await run_active(
            PathTraversalCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/files"),
            base_request=RequestSpec(
                method="GET", path="/api/files", query=[("name", "report.txt")]
            ),
            point=point("query", "name"),
            profile=profile("path-traversal"),
        )
        assert [f.rule_id for f in findings] == ["path_traversal.file"]

    async def test_no_fp_on_benign_file(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return text_response("report body with the word root in a sentence")

        findings = await run_active(
            PathTraversalCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/files"),
            base_request=RequestSpec(
                method="GET", path="/api/files", query=[("name", "report.txt")]
            ),
            point=point("query", "name"),
            profile=profile("path-traversal"),
        )
        assert findings == []


class TestXxe:
    def _endpoint(self):
        from chaos_kitten.models.surface import RequestBody

        return make_endpoint(
            "POST",
            "/api/import",
            request_body=RequestBody(media_type="application/xml", json_schema={}),
        )

    async def test_true_positive_file_read(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode("utf-8", "replace")
            if "ENTITY" in body or "SYSTEM" in body:
                return text_response(
                    "root:x:0:0:root:/root:/bin/bash", content_type="application/xml"
                )
            return text_response("<ok/>", content_type="application/xml")

        findings = await run_active(
            XxeCheck(),
            target=FakeTarget(handler=handler),
            endpoint=self._endpoint(),
            base_request=RequestSpec(
                method="POST",
                path="/api/import",
                body=RawBody(
                    content="<note><to>x</to></note>", content_type="application/xml"
                ),
            ),
            point=point("body", ""),
            profile=profile("xxe"),
        )
        assert findings and findings[0].rule_id == "xxe.file"


# ------------------------------------------------------------------------ NoSQLi


class TestNosqli:
    async def test_true_positive_operator_bypass(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request_body_json(request) or {}
            user = body.get("username")
            if isinstance(user, dict) and "$ne" in user:
                return json_response({"token": "sess", "user": "admin"})
            if isinstance(user, dict):  # $in: [] and friends -> no match
                return json_response({"error": "no user"}, status=401)
            return json_response({"error": "invalid"}, status=401)

        findings = await run_active(
            NosqliCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("POST", "/api/login"),
            base_request=RequestSpec(
                method="POST",
                path="/api/login",
                body=JsonBody(value={"username": "alice", "password": "x"}),
            ),
            point=point("body", "/username", json_type="string"),
            profile=profile("nosqli"),
        )
        assert [f.rule_id for f in findings] == ["nosqli.operator"]


# ------------------------------------------------------------------ open redirect


class TestOpenRedirect:
    async def test_true_positive(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            nxt = query_value(request, "next") or "/"
            return httpx.Response(302, headers={"location": nxt})

        findings = await run_active(
            OpenRedirectCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/redirect"),
            base_request=RequestSpec(
                method="GET", path="/api/redirect", query=[("next", "/home")]
            ),
            point=point("query", "next"),
            profile=profile("open-redirect"),
        )
        assert [f.rule_id for f in findings] == ["open_redirect.location"]

    async def test_no_fp_on_fixed_destination(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                302, headers={"location": "/dashboard"}
            )  # ignores next

        findings = await run_active(
            OpenRedirectCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/redirect"),
            base_request=RequestSpec(
                method="GET", path="/api/redirect", query=[("next", "/home")]
            ),
            point=point("query", "next"),
            profile=profile("open-redirect"),
        )
        assert findings == []


class TestSsrf:
    def _base(self):
        return RequestSpec(
            method="GET",
            path="/api/fetch",
            query=[("url", "https://example.com/logo.png")],
        )

    async def test_true_positive_metadata(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            url = query_value(request, "url") or ""
            if "169.254.169.254" in url or "metadata" in url:
                return text_response(
                    'iam/security-credentials/role\n{"AccessKeyId": "ASIA...", "Token": "x"}'
                )
            return text_response("<svg>a logo</svg>")

        findings = await run_active(
            SsrfCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/fetch"),
            base_request=self._base(),
            point=point("query", "url"),
            profile=profile("ssrf"),
        )
        assert [f.rule_id for f in findings] == ["ssrf.metadata"]

    async def test_no_fp_when_no_metadata_signature(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return text_response("<svg>a perfectly ordinary image</svg>")

        findings = await run_active(
            SsrfCheck(),
            target=FakeTarget(handler=handler),
            endpoint=make_endpoint("GET", "/api/fetch"),
            base_request=self._base(),
            point=point("query", "url"),
            profile=profile("ssrf"),
        )
        assert findings == []


def test_json_module_available() -> None:
    # guard: json import is used by helpers above
    assert json.dumps({"a": 1}) == '{"a": 1}'
