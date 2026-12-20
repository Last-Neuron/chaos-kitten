"""Scans CRUD, config building, cancel/delete, queueing and findings (fake engine)."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import stat
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.engine.store import OWNER_FILE, RunStore
from chaos_kitten.models.common import Severity
from chaos_kitten.models.scan import ScanResult, ScanStatus
from tests.server._support import (
    OPENAPI_SPEC,
    SPEC_TEXT,
    TARGET,
    FakeEngineFactory,
    Script,
    iter_lines,
    make_finding,
)
from tests.server.conftest import Harness, HarnessFactory


def _config() -> ChaosKittenConfig:
    return ChaosKittenConfig.model_validate({"target": {"base_url": TARGET}})


def _error(response: Any) -> dict[str, Any]:
    body = response.json()
    assert set(body) == {"error"}, body
    err: dict[str, Any] = body["error"]
    assert isinstance(err["message"], str) and err["message"]
    return err


# ----------------------------------------------------------------- create


async def test_create_scan_returns_a_pending_summary_and_runs(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={
            "name": "  nightly   run ",
            "target": TARGET + "/",
            "spec_content": SPEC_TEXT,
        },
    )
    assert response.status_code == 202, response.text
    summary = response.json()
    assert summary["status"] == "pending"
    assert summary["name"] == "nightly run"
    assert summary["target"] == TARGET
    assert response.headers["location"] == f"/api/v1/scans/{summary['id']}"
    assert set(summary) >= {
        "id",
        "name",
        "status",
        "target",
        "api_title",
        "spec_source",
        "started_at",
        "finished_at",
        "stats",
        "max_severity",
    }

    await harness.wait_done(summary["id"])
    result = (await harness.client.get(f"/api/v1/scans/{summary['id']}")).json()
    assert result["status"] == "completed"
    assert result["name"] == "nightly run"
    assert len(result["findings"]) == 3
    assert result["findings"][0]["endpoint"] == "GET /items"


async def test_uploaded_spec_is_written_privately_to_the_run_dir(
    harness: Harness,
) -> None:
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    run_dir = harness.store.path(summary["id"])
    spec_file = run_dir / "spec.json"
    assert spec_file.read_text(encoding="utf-8") == SPEC_TEXT
    if os.name == "posix":
        assert stat.S_IMODE(spec_file.stat().st_mode) == 0o600
    config = harness.engines.configs[0]
    assert config.target.spec == str(spec_file)
    stored_config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    assert stored_config["target"]["spec"] == str(spec_file)


async def test_yaml_and_graphql_specs_get_matching_file_names(harness: Harness) -> None:
    yaml_spec = "openapi: 3.0.3\ninfo: {title: T, version: '1'}\npaths: {}\n"
    sdl = "type Query { me: String }"
    first = await harness.submit(spec_content=yaml_spec)
    second = await harness.submit(spec_content=sdl)
    await harness.wait_done(first["id"])
    await harness.wait_done(second["id"])
    assert (harness.store.path(first["id"]) / "spec.yaml").is_file()
    assert (harness.store.path(second["id"]) / "spec.graphql").is_file()


async def test_spec_url_is_passed_to_the_engine(harness: Harness) -> None:
    summary = await harness.submit(spec_content=None, spec_url=f"{TARGET}/openapi.json")
    await harness.wait_done(summary["id"])
    assert harness.engines.configs[0].target.spec == f"{TARGET}/openapi.json"


@pytest.mark.parametrize(
    ("spec_url", "allowed", "ok"),
    [
        ("https://raw.example.org/openapi.json", [], False),
        ("http://api.test:9999/openapi.json", [], False),
        ("http://169.254.169.254/openapi.json", [], False),
        ("https://raw.example.org/openapi.json", ["raw.example.org"], True),
        ("https://api.test/openapi.json", [], True),
    ],
)
async def test_spec_url_must_be_in_scan_scope(
    harness: Harness, spec_url: str, allowed: list[str], ok: bool
) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={
            "target": TARGET,
            "spec_url": spec_url,
            "safety": {"allowed_domains": allowed},
        },
    )
    if ok:
        assert response.status_code == 202, response.text
        await harness.wait_done(response.json()["id"])
    else:
        assert response.status_code == 422, response.text
        err = _error(response)
        assert err["details"][0]["loc"] == ["body", "spec_url"]
        assert "allowed_domains" in err["message"]
        assert harness.store.list_scans() == []


async def test_no_spec_lets_the_engine_probe(harness: Harness) -> None:
    summary = await harness.submit(spec_content=None)
    await harness.wait_done(summary["id"])
    assert harness.engines.configs[0].target.spec is None


async def test_request_sections_are_merged_over_operator_defaults(
    make_harness: HarnessFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPERATOR_HEADER", "from-env")
    harness = await make_harness(
        scan_defaults={
            "target": {"headers": {"X-Operator": "${OPERATOR_HEADER}"}},
            "safety": {"max_requests": 77, "exclude_paths": ["/logout"]},
            "executor": {"rate_limit": 3},
            "auth": {
                "identities": {"default": {"type": "bearer", "token": "op-token"}}
            },
        }
    )
    summary = await harness.submit(
        intensity="high",
        profiles=["sqli"],
        safety={"dry_run": True},
        executor={"max_concurrency": 2, "timeout": {"read": 9}},
        scan={"fuzz": True, "goal": "find IDORs"},
        llm={"provider": "none"},
        auth={
            "identities": {"user_b": {"type": "api_key", "name": "X-Key", "value": "k"}}
        },
    )
    await harness.wait_done(summary["id"])
    config = harness.engines.configs[0]
    assert config.target.headers == {"X-Operator": "from-env"}  # defaults are expanded
    assert config.safety.max_requests == 77 and config.safety.dry_run is True
    assert config.safety.exclude_paths == ["/logout"]
    assert config.executor.rate_limit == 3 and config.executor.max_concurrency == 2
    assert config.executor.timeout.read == 9
    assert config.scan.intensity == "high" and config.scan.profiles == ["sqli"]
    assert config.scan.fuzz is True and config.scan.goal == "find IDORs"
    assert config.llm.provider == "none"
    # identities from the request replace the operator's wholesale
    assert set(config.auth.identities) == {"user_b"}


async def test_request_values_are_never_env_expanded(
    harness: Harness, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SERVER_SECRET", "do-not-leak")
    summary = await harness.submit(
        headers={"X-Leak": "${SERVER_SECRET}"},
        auth={
            "identities": {"default": {"type": "bearer", "token": "${SERVER_SECRET}"}}
        },
    )
    await harness.wait_done(summary["id"])
    config = harness.engines.configs[0]
    assert config.target.headers["X-Leak"] == "${SERVER_SECRET}"
    token = config.auth.identities["default"].token
    assert token is not None and token.get_secret_value() == "${SERVER_SECRET}"


@pytest.mark.parametrize(
    ("body", "loc"),
    [
        ({"target": "ftp://x.example"}, ["body", "target"]),
        ({"target": "not a url"}, ["body", "target"]),
        ({"target": TARGET, "spec_url": "file:///etc/passwd"}, ["body", "spec_url"]),
        ({"target": TARGET, "intensity": "extreme"}, ["body", "intensity"]),
        (
            {"target": TARGET, "safety": {"max_requests": 0}},
            ["body", "safety", "max_requests"],
        ),
        ({"target": TARGET, "surprise": 1}, ["body", "surprise"]),
        (
            {"target": TARGET, "executor": {"proxy": "http://evil:8080"}},
            ["body", "executor", "proxy"],
        ),
        (
            {"target": TARGET, "llm": {"base_url": "http://evil"}},
            ["body", "llm", "base_url"],
        ),
        (
            {"target": TARGET, "scan": {"profile_dirs": ["/etc"]}},
            ["body", "scan", "profile_dirs"],
        ),
        (
            {"target": TARGET, "scan": {"interactive": True}},
            ["body", "scan", "interactive"],
        ),
        ({"target": TARGET, "headers": {"Bad Header": "x"}}, ["body", "headers"]),
        (
            {"target": TARGET, "headers": {"X-A": "a\r\nInjected: 1"}},
            ["body", "headers"],
        ),
    ],
)
async def test_invalid_requests_are_422_with_details(
    harness: Harness, body: dict[str, Any], loc: list[str]
) -> None:
    response = await harness.client.post("/api/v1/scans", json=body)
    assert response.status_code == 422, response.text
    err = _error(response)
    assert err["code"] == "validation_error"
    locs = [d["loc"] for d in err["details"]]
    assert any(item[: len(loc)] == loc for item in locs), locs
    assert all("input" not in d for d in err["details"])
    assert harness.engines.engines == []


async def test_both_spec_url_and_content_are_refused(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={
            "target": TARGET,
            "spec_url": f"{TARGET}/o.json",
            "spec_content": SPEC_TEXT,
        },
    )
    assert response.status_code == 422
    assert "not both" in _error(response)["message"]


async def test_unparseable_spec_content_is_422_on_the_field(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans", json={"target": TARGET, "spec_content": "{not: [valid"}
    )
    assert response.status_code == 422, response.text
    err = _error(response)
    assert err["details"][0]["loc"] == ["body", "spec_content"]
    assert harness.store.list_scans() == []  # nothing was reserved


async def test_invalid_identity_is_422_and_secrets_are_not_echoed(
    harness: Harness,
) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={
            "target": TARGET,
            "auth": {
                "identities": {"default": {"type": "basic", "password": "hunter2"}}
            },
        },
    )
    assert response.status_code == 422, response.text
    err = _error(response)
    assert any(d["loc"][:3] == ["body", "auth", "identities"] for d in err["details"])
    assert "hunter2" not in response.text


async def test_bad_identity_names_are_refused(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={"target": TARGET, "auth": {"identities": {"../x": {"type": "none"}}}},
    )
    assert response.status_code == 422


async def test_unknown_profile_selectors_are_422(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans",
        json={
            "target": TARGET,
            "profiles": ["sqli", "sqlx"],
            "scan": {"exclude_profiles": ["nope"]},
        },
    )
    assert response.status_code == 422, response.text
    err = _error(response)
    by_loc = {tuple(d["loc"]): d["msg"] for d in err["details"]}
    assert "sqlx" in by_loc[("body", "profiles")]
    assert "nope" in by_loc[("body", "scan", "exclude_profiles")]


async def test_profile_categories_and_tags_are_valid_selectors(
    harness: Harness,
) -> None:
    summary = await harness.submit(profiles=["injection", "xss"])
    await harness.wait_done(summary["id"])


async def test_malformed_json_is_422(harness: Harness) -> None:
    response = await harness.client.post(
        "/api/v1/scans", content=b"{nope", headers={"content-type": "application/json"}
    )
    assert response.status_code == 422
    assert _error(response)["code"] == "validation_error"


# -------------------------------------------------------------------- read


async def test_list_scans_filters_and_paginates(harness: Harness) -> None:
    ids = []
    for name in ("alpha", "beta", "gamma"):
        summary = await harness.submit(name=name)
        ids.append(summary["id"])
        await harness.wait_done(summary["id"])
    page = (await harness.client.get("/api/v1/scans")).json()
    assert page["total"] == 3
    assert [s["name"] for s in page["items"]] == [
        "gamma",
        "beta",
        "alpha",
    ]  # newest first

    page = (
        await harness.client.get("/api/v1/scans", params={"limit": 1, "offset": 1})
    ).json()
    assert page["total"] == 3 and [s["name"] for s in page["items"]] == ["beta"]

    page = (await harness.client.get("/api/v1/scans", params={"q": "ALPHA"})).json()
    assert [s["name"] for s in page["items"]] == ["alpha"]
    page = (await harness.client.get("/api/v1/scans", params={"q": "api.test"})).json()
    assert page["total"] == 3

    page = (
        await harness.client.get("/api/v1/scans", params={"status": "completed"})
    ).json()
    assert page["total"] == 3
    page = (
        await harness.client.get("/api/v1/scans", params={"status": "failed,running"})
    ).json()
    assert page["total"] == 0


@pytest.mark.parametrize(
    "params",
    [
        {"status": "exploded"},
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"limit": "x"},
    ],
)
async def test_list_scans_rejects_bad_parameters(
    harness: Harness, params: dict[str, Any]
) -> None:
    response = await harness.client.get("/api/v1/scans", params=params)
    assert response.status_code == 422
    assert _error(response)["code"] == "validation_error"


@pytest.mark.parametrize("scan_id", ["nope", "20261208-000000-abcdef", "..", "a..b"])
async def test_unknown_scans_are_404(harness: Harness, scan_id: str) -> None:
    for method, path in (
        ("GET", f"/api/v1/scans/{scan_id}"),
        ("GET", f"/api/v1/scans/{scan_id}/findings"),
        ("GET", f"/api/v1/scans/{scan_id}/report"),
        ("GET", f"/api/v1/scans/{scan_id}/events"),
        ("POST", f"/api/v1/scans/{scan_id}/cancel"),
        ("DELETE", f"/api/v1/scans/{scan_id}"),
    ):
        response = await harness.client.request(method, path)
        assert response.status_code == 404, (method, path, response.text)
        assert _error(response)["code"] == "not_found"


async def test_running_scan_shows_findings_from_the_incremental_log(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    result = (await harness.client.get(f"/api/v1/scans/{summary['id']}")).json()
    assert result["status"] == "running"
    assert len(result["findings"]) == 3
    assert result["stats"]["findings"] == 3
    assert result["stats"]["by_severity"]["high"] == 1
    gate.set()
    await harness.wait_done(summary["id"])


# ----------------------------------------------------------------- findings


async def _finished_scan(harness: Harness) -> str:
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    scan_id: str = summary["id"]
    return scan_id


@pytest.mark.parametrize(
    ("params", "rules"),
    [
        ({}, {"sqli.error", "xss.reflected", "headers.missing"}),
        ({"severity": "high"}, {"sqli.error"}),
        ({"severity": "HIGH,low"}, {"sqli.error", "headers.missing"}),
        ({"confidence": "tentative"}, {"xss.reflected"}),
        ({"category": "xss"}, {"xss.reflected"}),
        ({"q": "cwe-89"}, {"sqli.error"}),
        ({"q": "/search"}, {"xss.reflected"}),
        ({"severity": "critical"}, set()),
    ],
)
async def test_findings_filters(
    harness: Harness, params: dict[str, str], rules: set[str]
) -> None:
    scan_id = await _finished_scan(harness)
    page = (
        await harness.client.get(f"/api/v1/scans/{scan_id}/findings", params=params)
    ).json()
    assert {f["rule_id"] for f in page["items"]} == rules
    assert page["total"] == len(rules)


@pytest.mark.parametrize("params", [{"severity": "spicy"}, {"confidence": "maybe"}])
async def test_findings_filters_reject_unknown_values(
    harness: Harness, params: dict[str, str]
) -> None:
    scan_id = await _finished_scan(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/findings", params=params
    )
    assert response.status_code == 422


async def test_get_one_finding(harness: Harness) -> None:
    scan_id = await _finished_scan(harness)
    finding_id = make_finding("sqli.error").id
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/findings/{finding_id}"
    )
    assert response.status_code == 200
    assert response.json()["rule_id"] == "sqli.error"
    assert response.json()["evidence"]["summary"]
    missing = await harness.client.get(f"/api/v1/scans/{scan_id}/findings/deadbeef")
    assert missing.status_code == 404 and _error(missing)["code"] == "not_found"


# ----------------------------------------------------------- cancel / delete


async def test_cancel_a_running_scan(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    response = await harness.client.post(f"/api/v1/scans/{summary['id']}/cancel")
    assert response.status_code == 202, response.text
    assert response.json()["id"] == summary["id"]
    await harness.wait_done(summary["id"])
    assert harness.engines.engines[0].cancel_called
    result = (await harness.client.get(f"/api/v1/scans/{summary['id']}")).json()
    assert result["status"] == "cancelled"


async def test_cancel_a_queued_scan(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), max_concurrent_scans=1
    )
    first = await harness.submit(name="first")
    await harness.wait_started()
    second = await harness.submit(name="second")
    assert harness.manager.get(second["id"]) is not None
    assert harness.manager.get(second["id"]).state == "queued"  # type: ignore[union-attr]
    listed = (
        await harness.client.get("/api/v1/scans", params={"status": "pending"})
    ).json()
    assert [s["id"] for s in listed["items"]] == [second["id"]]

    response = await harness.client.post(f"/api/v1/scans/{second['id']}/cancel")
    assert response.status_code == 202
    assert response.json()["status"] == "cancelled"
    assert len(harness.engines.engines) == 1  # the queued scan never got an engine
    result = (await harness.client.get(f"/api/v1/scans/{second['id']}")).json()
    assert result["status"] == "cancelled"
    assert "cancelled before it started" in " ".join(result["errors"])
    events = list(iter_lines(harness.store.events_path(second["id"])))
    assert [e["type"] for e in events] == ["scan.finished"]
    assert events[0]["data"]["status"] == "cancelled"

    gate.set()
    await harness.wait_done(first["id"])
    assert (await harness.client.get(f"/api/v1/scans/{first['id']}")).json()[
        "status"
    ] == "completed"


async def test_queued_scan_keeps_a_heartbeat(make_harness: HarnessFactory) -> None:
    """A scan waiting for a slot must not look abandoned to other processes."""
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), max_concurrent_scans=1
    )
    harness.manager.heartbeat_interval = 0.02
    first = await harness.submit(name="first")
    await harness.wait_started()
    second = await harness.submit(name="second")
    owner_file = harness.store.path(second["id"]) / OWNER_FILE
    os.utime(owner_file, (1.0, 1.0))  # as if the heartbeat had stopped long ago
    other_host = RunStore(harness.store.root, hostname="another-replica")
    assert not other_host.is_live(second["id"])
    for _ in range(200):
        if owner_file.stat().st_mtime > 1.0:
            break
        await asyncio.sleep(0.01)
    assert other_host.is_live(second["id"])
    gate.set()
    await harness.wait_done(first["id"])
    await harness.wait_done(second["id"])
    assert not owner_file.exists()


async def test_cancel_a_finished_scan_is_a_conflict(harness: Harness) -> None:
    scan_id = await _finished_scan(harness)
    response = await harness.client.post(f"/api/v1/scans/{scan_id}/cancel")
    assert response.status_code == 409
    err = _error(response)
    assert err["code"] == "conflict" and "completed" in err["message"]


async def test_delete_a_finished_scan(harness: Harness) -> None:
    scan_id = await _finished_scan(harness)
    response = await harness.client.delete(f"/api/v1/scans/{scan_id}")
    assert response.status_code == 204 and response.content == b""
    assert not harness.store.exists(scan_id)
    assert (await harness.client.get(f"/api/v1/scans/{scan_id}")).status_code == 404
    assert (await harness.client.delete(f"/api/v1/scans/{scan_id}")).status_code == 404


async def test_delete_a_running_scan_cancels_it_first(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    response = await harness.client.delete(f"/api/v1/scans/{summary['id']}")
    assert response.status_code == 204
    assert harness.engines.engines[0].cancel_called
    assert not harness.store.exists(summary["id"])
    assert harness.manager.get(summary["id"]) is None


async def test_scans_run_by_another_process_cannot_be_cancelled_or_deleted(
    harness: Harness,
) -> None:
    # e.g. the CLI running a scan in the same data dir (alive: it is our own pid)
    other = RunStore(harness.store.root)
    result = ScanResult(
        id="20261208-000000-cli001", target=TARGET, status=ScanStatus.RUNNING
    )
    other.create(result.id, _config(), result=result)
    cancel = await harness.client.post(f"/api/v1/scans/{result.id}/cancel")
    assert cancel.status_code == 409 and "another process" in _error(cancel)["message"]
    delete = await harness.client.delete(f"/api/v1/scans/{result.id}")
    assert delete.status_code == 409
    assert harness.store.exists(result.id)


async def test_queue_limit_is_enforced(make_harness: HarnessFactory) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)),
        max_concurrent_scans=1,
        max_queued_scans=1,
    )
    await harness.submit()
    await harness.wait_started()
    await harness.submit()
    response = await harness.client.post(
        "/api/v1/scans", json={"target": TARGET, "spec_content": SPEC_TEXT}
    )
    assert response.status_code == 429
    assert _error(response)["code"] == "too_many_scans"
    gate.set()


async def test_scans_run_concurrently_up_to_the_limit(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), max_concurrent_scans=2
    )
    for _ in range(3):
        await harness.submit()
    await harness.wait_started(0)
    await harness.wait_started(1)
    await asyncio.sleep(0.05)
    assert harness.manager.running_count == 2 and harness.manager.queued_count == 1
    gate.set()
    for managed in list(harness.manager.active()):
        await asyncio.wait_for(managed.done.wait(), 10)
    assert len(harness.engines.engines) == 3


async def test_an_engine_crash_fails_the_scan_cleanly(
    make_harness: HarnessFactory,
) -> None:
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(crash=RuntimeError("kaboom")))
    )
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    result = (await harness.client.get(f"/api/v1/scans/{summary['id']}")).json()
    assert result["status"] == "failed"
    assert any("kaboom" in e for e in result["errors"])
    events = list(iter_lines(harness.store.events_path(summary["id"])))
    assert events[-1]["type"] == "scan.finished"
    assert events[-1]["data"]["status"] == "failed"


async def test_an_engine_factory_failure_fails_the_scan(
    make_harness: HarnessFactory,
) -> None:
    engines = FakeEngineFactory(fail_with=ValueError("no engine for you"))
    harness = await make_harness(engines=engines)
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    result = (await harness.client.get(f"/api/v1/scans/{summary['id']}")).json()
    assert result["status"] == "failed"
    assert not harness.store.is_live(summary["id"])


async def test_shutdown_cancels_running_and_queued_scans(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(
        engines=FakeEngineFactory(script=Script(gate=gate)), max_concurrent_scans=1
    )
    running = await harness.submit()
    await harness.wait_started()
    queued = await harness.submit()
    await harness.manager.shutdown(timeout=5.0)
    assert harness.store.load_result(running["id"]).status is ScanStatus.CANCELLED
    queued_result = harness.store.load_result(queued["id"])
    assert queued_result.status is ScanStatus.CANCELLED
    assert any("shut down" in e for e in queued_result.errors)
    response = await harness.client.post(
        "/api/v1/scans", json={"target": TARGET, "spec_content": SPEC_TEXT}
    )
    assert response.status_code == 503


async def test_stale_pending_scan_from_a_dead_server_is_incomplete(
    harness: Harness,
) -> None:
    result = ScanResult(
        id="20261208-000000-dead01", target=TARGET, status=ScanStatus.PENDING
    )
    RunStore(harness.store.root).create(result.id, _config(), result=result)
    owner = harness.store.path(result.id) / OWNER_FILE
    owner.write_text(json.dumps({"pid": 2**30, "host": socket.gethostname()}))
    response = await harness.client.get(f"/api/v1/scans/{result.id}")
    assert response.json()["status"] == "incomplete"
    cancel = await harness.client.post(f"/api/v1/scans/{result.id}/cancel")
    assert cancel.status_code == 409
    assert (
        await harness.client.delete(f"/api/v1/scans/{result.id}")
    ).status_code == 204


async def test_config_defaults_and_info(harness: Harness) -> None:
    defaults = (await harness.client.get("/api/v1/config/defaults")).json()
    assert set(defaults) == {"scan", "safety", "executor", "llm"}
    assert defaults["scan"]["intensity"] == "medium"
    assert defaults["safety"]["destructive_mode"] is False
    assert defaults["executor"]["max_concurrency"] >= 1

    info = (await harness.client.get("/api/v1/info")).json()
    assert info["version"]
    assert info["auth_required"] is False
    assert info["data_dir"] == str(harness.store.root)
    assert set(info["llm"]) == {"available", "provider", "model", "reason"}
    assert info["llm"]["available"] is False and info["llm"]["reason"]
    assert set(info["extras"]) == {"pdf", "mfa", "browser"}
    assert info["profiles"] >= 10

    health = (await harness.client.get("/api/v1/health")).json()
    assert health["status"] == "ok" and health["version"] == info["version"]


async def test_config_defaults_redact_operator_secrets(
    make_harness: HarnessFactory,
) -> None:
    harness = await make_harness(
        scan_defaults={"executor": {"proxy": "http://user:pa55word@proxy.local:8080"}}
    )
    body = (await harness.client.get("/api/v1/config/defaults")).text
    assert "pa55word" not in body


async def test_invalid_operator_defaults_fail_at_startup(
    make_harness: HarnessFactory,
) -> None:
    from chaos_kitten.exceptions import ConfigError

    with pytest.raises(ConfigError):
        await make_harness(scan_defaults={"safety": {"max_requests": -5}})


async def test_profiles_endpoints(harness: Harness) -> None:
    profiles = (await harness.client.get("/api/v1/profiles")).json()
    ids = [p["id"] for p in profiles]
    assert ids == sorted(ids) and "sqli" in ids
    sqli = next(p for p in profiles if p["id"] == "sqli")
    assert set(sqli) == {
        "id",
        "name",
        "category",
        "check",
        "severity",
        "description",
        "tags",
        "cwe",
        "owasp",
        "default_enabled",
        "experimental",
        "payload_count",
    }
    assert sqli["payload_count"] > 0
    assert any(
        not p["default_enabled"] for p in profiles
    )  # opt-in profiles are listed too

    detail = (await harness.client.get("/api/v1/profiles/sqli")).json()
    assert detail["id"] == "sqli" and detail["schema_version"] == 2
    assert isinstance(detail["payloads"], list)
    missing = await harness.client.get("/api/v1/profiles/does-not-exist")
    assert missing.status_code == 404 and _error(missing)["code"] == "not_found"


async def test_severity_counts_in_summary(harness: Harness) -> None:
    scan_id = await _finished_scan(harness)
    page = (await harness.client.get("/api/v1/scans")).json()
    item = next(s for s in page["items"] if s["id"] == scan_id)
    assert item["max_severity"] == Severity.HIGH.value
    assert item["stats"]["findings"] == 3
    assert OPENAPI_SPEC["info"]["title"] == item["api_title"]
