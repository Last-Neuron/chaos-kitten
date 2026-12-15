"""End-to-end oracle tests against the Vulnerable Kitten Lab (examples/demo_api).

Every check is run against the *real* Flask lab through the real HttpExecutor,
driven over ``httpx.WSGITransport`` (bridged into the async client, no sockets).
For each vulnerability the lab is documented to contain we assert a true
positive; for the safe controls we assert no false positive. This is the
integration proof that the detectors agree with ``expected_findings.yaml``.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from dataclasses import dataclass

import httpx
import pytest
from conftest import FakeTarget, make_config, profile, run_active, run_passive

from chaos_kitten.ingest import load_api_surface
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.http import RequestSpec
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.requests import build_baseline_request, injection_points

from chaos_kitten.detection.active.access_control import (  # isort: skip
    AuthMissingCheck,
    BolaCheck,
    MassAssignmentCheck,
)
from chaos_kitten.detection.active.file_read import PathTraversalCheck  # isort: skip
from chaos_kitten.detection.active.misconfig import CorsCheck  # isort: skip
from chaos_kitten.detection.active.sqli import SqliCheck  # isort: skip
from chaos_kitten.detection.active.urls import OpenRedirectCheck  # isort: skip
from chaos_kitten.detection.active.xss import XssCheck  # isort: skip
from chaos_kitten.detection.passive.errors import VerboseErrorsCheck  # isort: skip
from chaos_kitten.detection.passive.secrets import SecretsCheck  # isort: skip
from chaos_kitten.detection.passive.sensitive import SensitiveDataCheck  # isort: skip

LAB_AUTH = {
    "identities": {
        "default": {"type": "bearer", "token": "alice-token"},
        "user_b": {"type": "bearer", "token": "bob-token"},
    }
}


def _load_lab_app(data_dir: str):
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "kitten_lab_app", "examples/demo_api/app.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_app(data_dir)


@dataclass
class Lab:
    app: object
    surface: ApiSurface

    def endpoint(self, key: str) -> Endpoint:
        return next(e for e in self.surface.endpoints if e.key == key)

    def baseline(self, key: str) -> RequestSpec:
        return build_baseline_request(self.endpoint(key), surface=self.surface)

    def point(self, key: str, location: str, name: str) -> InjectionPoint:
        ep = self.endpoint(key)
        base = self.baseline(key)
        for p in injection_points(ep, base, surface=self.surface):
            if p.location.value == location and p.name == name:
                return p
        raise LookupError(f"{location}:{name} not found on {key}")

    def target(self) -> FakeTarget:
        wsgi = httpx.WSGITransport(app=self.app)

        def handler(request: httpx.Request) -> httpx.Response:
            # Bridge the sync WSGI transport into the async client: realise the
            # body so the response carries a plain byte stream.
            resp = wsgi.handle_request(request)
            resp.read()
            return httpx.Response(
                resp.status_code, headers=resp.headers, content=resp.content
            )

        config = make_config(
            target={"base_url": "http://localhost:5000"},
            safety={"allowed_domains": ["localhost"]},
            auth=LAB_AUTH,
        )
        return FakeTarget(handler=handler, config=config)


@pytest.fixture(scope="module")
def lab(tmp_path_factory: pytest.TempPathFactory) -> Lab:
    data_dir = tmp_path_factory.mktemp("kitten-lab")
    app = _load_lab_app(str(data_dir))
    surface = asyncio.run(load_api_surface("examples/demo_api/openapi.yaml"))
    return Lab(app=app, surface=surface)


async def _run(
    lab: Lab, check, key: str, point, profile_id: str, identities=("default", "user_b")
):
    return await run_active(
        check,
        target=lab.target(),
        endpoint=lab.endpoint(key),
        base_request=lab.baseline(key),
        point=point,
        profile=profile(profile_id),
        surface=lab.surface,
        identities=identities,
    )


# ======================================================================= TRUE +


class TestLabTruePositives:
    async def test_sqli_error_in_search(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            SqliCheck(),
            "GET /api/search",
            lab.point("GET /api/search", "query", "q"),
            "sqli",
        )
        assert any(f.rule_id.startswith("sqli.") for f in findings)

    async def test_sqli_in_login_username(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            SqliCheck(),
            "POST /api/login",
            lab.point("POST /api/login", "body", "/username"),
            "sqli",
        )
        assert any(f.rule_id.startswith("sqli.") for f in findings)
        assert findings[0].parameter == "username"

    async def test_xss_in_greet(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            XssCheck(),
            "GET /api/greet",
            lab.point("GET /api/greet", "query", "name"),
            "xss",
        )
        assert [f.rule_id for f in findings] == ["xss.reflected"]

    async def test_path_traversal_in_files(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            PathTraversalCheck(),
            "GET /api/files",
            lab.point("GET /api/files", "query", "name"),
            "path-traversal",
        )
        assert [f.rule_id for f in findings] == ["path_traversal.file"]

    async def test_open_redirect(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            OpenRedirectCheck(),
            "GET /api/redirect",
            lab.point("GET /api/redirect", "query", "next"),
            "open-redirect",
        )
        assert [f.rule_id for f in findings] == ["open_redirect.location"]

    async def test_bola_cross_user(self, lab: Lab) -> None:
        findings = await _run(
            lab, BolaCheck(), "GET /api/users/{user_id}", None, "bola"
        )
        assert [f.rule_id for f in findings] == ["bola.cross_user"]
        assert findings[0].parameter == "user_id"

    async def test_mass_assignment_in_register(self, lab: Lab) -> None:
        findings = await _run(
            lab, MassAssignmentCheck(), "POST /api/register", None, "mass-assignment"
        )
        assert [f.rule_id for f in findings] == ["mass_assignment.reflected"]

    async def test_auth_missing_on_admin_users(self, lab: Lab) -> None:
        findings = await _run(
            lab, AuthMissingCheck(), "GET /api/admin/users", None, "auth-missing"
        )
        assert [f.rule_id for f in findings] == ["auth.missing"]
        assert findings[0].severity.value == "high"

    async def test_cors_host_wide(self, lab: Lab) -> None:
        findings = await _run(lab, CorsCheck(), "GET /api/health", None, "cors")
        assert findings and findings[0].rule_id == "cors.reflected_origin"
        assert findings[0].method is None and findings[0].path is None


class TestLabPassiveTruePositives:
    async def test_secrets_on_debug_config(self, lab: Lab) -> None:
        findings = await run_passive(
            SecretsCheck(),
            target=lab.target(),
            spec=lab.baseline("GET /api/debug/config"),
        )
        assert [f.rule_id for f in findings] == ["secrets.exposed"]
        joined = " ".join(findings[0].evidence.matched)
        assert "AKIAIOSFODNN7EXAMPLE" not in joined  # redacted

    async def test_sensitive_password_hash_on_users(self, lab: Lab) -> None:
        findings = await run_passive(
            SensitiveDataCheck(),
            target=lab.target(),
            spec=lab.baseline("GET /api/users/{user_id}"),
        )
        assert [f.rule_id for f in findings] == ["sensitive_data.exposure"]
        assert any("password_hash" in m for m in findings[0].evidence.matched)

    async def test_verbose_error_on_crash(self, lab: Lab) -> None:
        findings = await run_passive(
            VerboseErrorsCheck(),
            target=lab.target(),
            spec=lab.baseline("GET /api/crash"),
        )
        assert [f.rule_id for f in findings] == ["errors.stack_trace"]


# ===================================================================== NO FALSE +


class TestLabSafeControls:
    async def test_no_sqli_on_safe_search(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            SqliCheck(),
            "GET /api/safe-search",
            lab.point("GET /api/safe-search", "query", "q"),
            "sqli",
        )
        assert findings == []

    async def test_no_xss_on_echo_json(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            XssCheck(),
            "POST /api/echo",
            lab.point("POST /api/echo", "body", "/message"),
            "xss",
        )
        assert findings == []

    async def test_no_auth_missing_on_me(self, lab: Lab) -> None:
        # /api/me requires auth and correctly rejects unauthenticated requests.
        findings = await _run(
            lab, AuthMissingCheck(), "GET /api/me", None, "auth-missing"
        )
        assert findings == []

    async def test_no_path_traversal_on_safe_search(self, lab: Lab) -> None:
        findings = await _run(
            lab,
            PathTraversalCheck(),
            "GET /api/safe-search",
            lab.point("GET /api/safe-search", "query", "q"),
            "path-traversal",
        )
        assert findings == []

    async def test_no_secrets_on_products(self, lab: Lab) -> None:
        findings = await run_passive(
            SecretsCheck(), target=lab.target(), spec=lab.baseline("GET /api/products")
        )
        assert findings == []

    async def test_no_sensitive_on_products(self, lab: Lab) -> None:
        findings = await run_passive(
            SensitiveDataCheck(),
            target=lab.target(),
            spec=lab.baseline("GET /api/products"),
        )
        assert findings == []
