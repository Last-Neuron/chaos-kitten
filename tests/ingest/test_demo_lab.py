"""The Vulnerable Kitten Lab spec: every endpoint, its security, parameters and baseline.

The baselines are replayed against the real lab application (Flask test
client, in-process, no sockets) to prove they are *valid* requests: a baseline
the target rejects with 400 would hide every vulnerability behind it.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from chaos_kitten.ingest import load_api_surface
from chaos_kitten.models import ApiSurface, JsonBody, ParamLocation, RequestSpec
from chaos_kitten.planning import build_baseline_request, injection_points
from tests.ingest.conftest import REPO_ROOT

LAB_SPECS = ["examples/demo_api/openapi.yaml", "examples/sample_openapi.json"]
TARGET = "http://127.0.0.1:5000"

# key -> (security, [(param, location, required)])
EXPECTED: dict[str, tuple[list[list[str]], list[tuple[str, str, bool]]]] = {
    "GET /": ([], []),
    "GET /api/health": ([], []),
    "GET /api/products": ([], []),
    "GET /api/search": ([], [("q", "query", True)]),
    "GET /api/safe-search": ([], [("q", "query", True)]),
    "GET /api/greet": ([], [("name", "query", True)]),
    "POST /api/echo": ([], []),
    "POST /api/login": ([], []),
    "POST /api/register": ([], []),
    "GET /api/me": ([["bearerAuth"]], []),
    "GET /api/users/{user_id}": ([["bearerAuth"]], [("user_id", "path", True)]),
    "GET /api/admin/users": ([["bearerAuth"]], []),
    # VULN-24 (BFLA) and its safe twin
    "GET /api/admin/stats": ([["bearerAuth"]], []),
    "GET /api/admin/audit-log": ([["bearerAuth"]], []),
    "GET /api/debug/config": ([], []),
    "GET /api/files": ([], [("name", "query", True)]),
    "GET /api/redirect": ([], [("next", "query", True)]),
    "GET /api/crash": ([], [("debug", "query", True)]),
    # VULN-22 notes (BOLA) and their owner-scoped twin
    "POST /api/notes": ([["bearerAuth"]], []),
    "GET /api/notes/{note_id}": ([["bearerAuth"]], [("note_id", "path", True)]),
    "PATCH /api/notes/{note_id}": ([["bearerAuth"]], [("note_id", "path", True)]),
    "DELETE /api/notes/{note_id}": ([["bearerAuth"]], [("note_id", "path", True)]),
    "POST /api/private-notes": ([["bearerAuth"]], []),
    "GET /api/private-notes/{note_id}": ([["bearerAuth"]], [("note_id", "path", True)]),
    "PATCH /api/private-notes/{note_id}": (
        [["bearerAuth"]],
        [("note_id", "path", True)],
    ),
    "DELETE /api/private-notes/{note_id}": (
        [["bearerAuth"]],
        [("note_id", "path", True)],
    ),
    # VULN-23 coupons (race) and the locked voucher twin
    "POST /api/coupons": ([["bearerAuth"]], []),
    "POST /api/coupons/{code}/redeem": ([["bearerAuth"]], [("code", "path", True)]),
    "POST /api/vouchers": ([["bearerAuth"]], []),
    "POST /api/vouchers/{code}/redeem": ([["bearerAuth"]], [("code", "path", True)]),
    # VULN-13/14 simulated assistant and its safe FAQ twin (public)
    "POST /api/assistant/chat": ([], []),
    "POST /api/assistant/faq": ([], []),
}
#: Item endpoints keyed by server-generated UUIDs: no example id can exist on a
#: fresh lab, so their baselines are well-formed requests answered with 404
#: (the stateful phase creates real notes first).
UUID_ITEM_ENDPOINTS = {
    f"{method} /api/{kind}/{{note_id}}"
    for method in ("GET", "PATCH", "DELETE")
    for kind in ("notes", "private-notes")
}


@pytest.fixture(scope="module", params=LAB_SPECS)
def lab_surface(request: pytest.FixtureRequest) -> ApiSurface:
    return asyncio.run(
        load_api_surface(str(REPO_ROOT / request.param), base_url=TARGET)
    )


def _baselines(surface: ApiSurface) -> dict[str, RequestSpec]:
    return {
        ep.key: build_baseline_request(ep, surface=surface) for ep in surface.endpoints
    }


class TestLabSurface:
    def test_metadata(self, lab_surface: ApiSurface) -> None:
        assert lab_surface.spec_format == "openapi-3.0"
        assert lab_surface.title == "Vulnerable Kitten Lab"
        assert lab_surface.warnings == []
        scheme = lab_surface.security_schemes["bearerAuth"]
        assert (scheme.type, scheme.scheme) == ("http", "bearer")
        assert lab_surface.global_security == [["bearerAuth"]]

    def test_every_endpoint_security_and_parameters(
        self, lab_surface: ApiSurface
    ) -> None:
        actual = {
            ep.key: (
                ep.security,
                [(p.name, p.location.value, p.required) for p in ep.parameters],
            )
            for ep in lab_surface.endpoints
        }
        assert actual == EXPECTED

    def test_base_path_is_target_relative(self, lab_surface: ApiSurface) -> None:
        assert all(ep.base_path == "" for ep in lab_surface.endpoints)

    def test_effective_auth(self, lab_surface: ApiSurface) -> None:
        protected = sorted(ep.key for ep in lab_surface.endpoints if ep.requires_auth)
        assert protected == sorted(
            key for key, (security, _) in EXPECTED.items() if security
        )
        assert (
            "GET /api/admin/users" in protected
        )  # VULN-05: declared secured, served open
        public = {ep.key for ep in lab_surface.endpoints if not ep.requires_auth}
        assert {"POST /api/assistant/chat", "POST /api/assistant/faq"} <= public


class TestLabBaselines:
    def test_register_body_has_no_role(self, lab_surface: ApiSurface) -> None:
        request = _baselines(lab_surface)["POST /api/register"]
        assert isinstance(request.body, JsonBody)
        assert set(request.body.value) == {"username", "password", "email"}
        assert "role" not in request.body.value

    def test_login_uses_the_documented_example(self, lab_surface: ApiSurface) -> None:
        request = _baselines(lab_surface)["POST /api/login"]
        assert isinstance(request.body, JsonBody)
        assert request.body.value == {"username": "alice", "password": "alice-password"}

    def test_user_id_path_value_is_usable(self, lab_surface: ApiSurface) -> None:
        request = _baselines(lab_surface)["GET /api/users/{user_id}"]
        assert request.path == "/api/users/{user_id}"
        assert request.path_params["user_id"].isdigit()

    def test_required_query_parameters_are_filled(
        self, lab_surface: ApiSurface
    ) -> None:
        baselines = _baselines(lab_surface)
        for key, (_, params) in EXPECTED.items():
            names = {
                name
                for name, location, required in params
                if location == "query" and required
            }
            assert names <= {k for k, _ in baselines[key].query}, key

    def test_no_baseline_is_destructive_or_authenticated(
        self, lab_surface: ApiSurface
    ) -> None:
        # Only the DELETE operations are destructive (safe mode never sends them).
        destructive = sorted(
            key
            for key, request in _baselines(lab_surface).items()
            if request.destructive
        )
        assert destructive == [
            "DELETE /api/notes/{note_id}",
            "DELETE /api/private-notes/{note_id}",
        ]
        for request in _baselines(lab_surface).values():
            assert request.destructive is (request.method == "DELETE")
            assert "Authorization" not in request.headers

    def test_injection_points_never_include_authorization(
        self, lab_surface: ApiSurface
    ) -> None:
        for ep in lab_surface.endpoints:
            request = build_baseline_request(ep, surface=lab_surface)
            points = injection_points(ep, request, surface=lab_surface)
            assert all(p.name.lower() != "authorization" for p in points)
            if ep.key == "POST /api/login":
                assert {(p.location, p.name) for p in points} == {
                    (ParamLocation.BODY, "/username"),
                    (ParamLocation.BODY, "/password"),
                }


def _load_lab_app(tmp_path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(
        "kitten_lab_app_under_test", REPO_ROOT / "examples/demo_api/app.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        sys.modules.pop(spec.name, None)
    return module.create_app(tmp_path)


async def test_baselines_are_accepted_by_the_lab(tmp_path: Path) -> None:
    pytest.importorskip("flask")
    surface = await load_api_surface(str(REPO_ROOT / LAB_SPECS[0]), base_url=TARGET)
    client = _load_lab_app(tmp_path).test_client()
    statuses: dict[str, int] = {}
    for ep in surface.endpoints:
        request = build_baseline_request(ep, surface=surface)
        path = ep.base_path + request.path
        for name, value in request.path_params.items():
            path = path.replace("{" + name + "}", value)
        headers = dict(request.headers)
        if ep.requires_auth:
            headers["Authorization"] = "Bearer alice-token"
        kwargs: dict[str, Any] = {"query_string": request.query, "headers": headers}
        if isinstance(request.body, JsonBody):
            kwargs["json"] = request.body.value
        response = client.open(
            path, method=request.method, follow_redirects=False, **kwargs
        )
        statuses[ep.key] = response.status_code
    # /api/crash?debug=1 is the lab's intentional verbose-error endpoint; the
    # UUID item endpoints answer a well-formed request for an unknown note 404.
    rejected = {
        k: s
        for k, s in statuses.items()
        if s >= 400 and k != "GET /api/crash" and k not in UUID_ITEM_ENDPOINTS
    }
    # alice is not an administrator: the safe twin of VULN-24 refuses that user.
    assert rejected == {"GET /api/admin/audit-log": 403}, statuses
    assert {k: statuses[k] for k in UUID_ITEM_ENDPOINTS} == dict.fromkeys(
        UUID_ITEM_ENDPOINTS, 404
    )
    assert statuses["POST /api/notes"] in (200, 201)
    assert statuses["POST /api/assistant/chat"] == 200
    assert statuses["POST /api/assistant/faq"] == 200
    assert statuses["POST /api/login"] == 200
    assert statuses["POST /api/register"] in (200, 201)
    assert statuses["GET /api/users/{user_id}"] == 200
    assert 300 <= statuses["GET /api/redirect"] < 400
