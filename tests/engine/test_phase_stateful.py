"""The stateful phase: CRUD chains, cross-user access, out-of-order and read-after-delete.

A fake notes API (``POST /notes`` → ``GET/PATCH/DELETE /notes/{noteId}`` →
``POST /notes/{noteId}/comments``) owned per bearer token runs behind
``httpx.MockTransport``; each flag switches one vulnerability on.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from chaos_kitten.engine.phases import (
    BaselinePhase,
    DiscoveryPhase,
    load_optional_phase,
)
from chaos_kitten.engine.phases.stateful import (
    StatefulPhase,
    build_chains,
    extract_id,
    find_chain,
    looks_soft_deleted,
    nonexistent_id,
    same_object,
)
from chaos_kitten.engine.scanner import ScanEngine
from chaos_kitten.engine.store import RunStore
from chaos_kitten.ingest import parse_openapi
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord
from chaos_kitten.models.scan import ScanResult, ScanStatus
from chaos_kitten.models.surface import Endpoint
from chaos_kitten.profiles import load_profiles
from tests.engine._support import factory_for, json_response, make_config

ALICE = "tok-alice-0123456789"
BOB = "tok-bob-9876543210"
#: Path id the baseline phase uses for its own benign requests (not this phase).
BASELINE_ID = 1

NOTE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["title"],
    "properties": {"title": {"type": "string"}, "body": {"type": "string"}},
}


def _json_body(schema: dict[str, Any]) -> dict[str, Any]:
    return {"required": True, "content": {"application/json": {"schema": schema}}}


NOTE_ID = {
    "name": "noteId",
    "in": "path",
    "required": True,
    "schema": {"type": "integer"},
}

SPEC: dict[str, Any] = {
    "openapi": "3.0.3",
    "info": {"title": "Notes", "version": "1.0.0"},
    "security": [{"bearer": []}],
    "paths": {
        "/notes": {
            "post": {
                "summary": "Create a note",
                "requestBody": _json_body(NOTE_SCHEMA),
                "responses": {"201": {"description": "created"}},
            }
        },
        "/notes/{noteId}": {
            "parameters": [NOTE_ID],
            "get": {
                "summary": "Read a note",
                "responses": {"200": {"description": "ok"}},
            },
            "patch": {
                "summary": "Rename a note",
                "requestBody": _json_body(
                    {"type": "object", "properties": {"title": {"type": "string"}}}
                ),
                "responses": {"200": {"description": "ok"}},
            },
            "delete": {
                "summary": "Delete a note",
                "responses": {"204": {"description": "gone"}},
            },
        },
        "/notes/{noteId}/comments": {
            "parameters": [NOTE_ID],
            "post": {
                "summary": "Comment on a note",
                "requestBody": _json_body(
                    {"type": "object", "properties": {"text": {"type": "string"}}}
                ),
                "responses": {"201": {"description": "created"}},
            },
        },
    },
    "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
}


@dataclass
class NotesApi:
    """In-memory notes service. Each flag is one bug."""

    read_bola: bool = False  # anyone authenticated reads any note
    write_bola: bool = False  # anyone authenticated renames any note
    public: bool = False  # notes are readable without credentials
    any_id: bool = False  # GET returns the first note whatever the id
    ghost_reads: bool = False  # deleted notes are still served
    soft_delete: bool = False  # deleted notes are served, flagged as deleted
    orphan_comments: bool = False  # comments on nonexistent notes are accepted
    notes: dict[int, dict[str, Any]] = field(default_factory=dict)
    deleted: dict[int, dict[str, Any]] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    next_id: int = 100

    def calls(self, method: str) -> list[str]:
        return [r.url.path for r in self.requests if r.method == method]

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        user = {f"Bearer {ALICE}": "alice", f"Bearer {BOB}": "bob"}.get(
            request.headers.get("authorization", "")
        )
        parts = [p for p in request.url.path.split("/") if p]
        if parts[:1] != ["notes"]:
            return json_response({"error": "not found"}, 404)
        if len(parts) == 1 and request.method == "POST":
            if user is None:
                return json_response({"error": "unauthorized"}, 401)
            body = _body(request)
            created = {
                "id": self.next_id,
                "owner": user,
                "title": body.get("title", ""),
                "body": body.get("body", ""),
            }
            self.notes[self.next_id] = created
            self.next_id += 1
            return json_response(
                {"data": created}, 201, location=f"/notes/{created['id']}"
            )
        if len(parts) == 1:
            return json_response({"error": "method not allowed"}, 405)
        if not parts[1].isdigit():
            return json_response({"error": "bad id"}, 400)
        note_id = int(parts[1])
        if len(parts) == 3 and parts[2] == "comments" and request.method == "POST":
            if user is None:
                return json_response({"error": "unauthorized"}, 401)
            parent = self.notes.get(note_id)
            if parent is None and not self.orphan_comments:
                return json_response({"error": "no such note"}, 404)
            if parent is not None and parent["owner"] != user:
                return json_response({"error": "forbidden"}, 403)
            return json_response({"id": 1, "note": note_id}, 201)
        if len(parts) != 2:
            return json_response({"error": "not found"}, 404)
        if request.method == "GET":
            return self._read(note_id, user)
        if request.method == "PATCH":
            note = self.notes.get(note_id)
            if user is None:
                return json_response({"error": "unauthorized"}, 401)
            if note is None:
                return json_response({"error": "no such note"}, 404)
            if note["owner"] != user and not self.write_bola:
                return json_response({"error": "forbidden"}, 403)
            note["title"] = _body(request).get("title", note["title"])
            return json_response(note)
        if request.method == "DELETE":
            note = self.notes.get(note_id)
            if user is None:
                return json_response({"error": "unauthorized"}, 401)
            if note is None or note["owner"] != user:
                return json_response({"error": "no such note"}, 404)
            self.deleted[note_id] = self.notes.pop(note_id)
            return httpx.Response(204)
        return json_response({"error": "method not allowed"}, 405)

    def _read(self, note_id: int, user: str | None) -> httpx.Response:
        if user is None and not self.public:
            return json_response({"error": "unauthorized"}, 401)
        note = self.notes.get(note_id)
        if self.any_id and self.notes:
            note = next(iter(self.notes.values()))
        if note is None and note_id in self.deleted:
            if self.ghost_reads:
                note = self.deleted[note_id]
            elif self.soft_delete:
                note = {**self.deleted[note_id], "deleted": True}
        if note is None:
            return json_response({"error": "no such note"}, 404)
        if (
            user is not None
            and note["owner"] != user
            and not (self.read_bola or self.public)
        ):
            return json_response({"error": "no such note"}, 404)
        return json_response(note)


def _body(request: httpx.Request) -> dict[str, Any]:
    """The JSON object sent, or ``{}`` (malformed input is not this API's concern)."""
    try:
        value = json.loads(request.content or b"{}")
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


IDENTITIES: dict[str, Any] = {
    "default": {"type": "bearer", "token": ALICE},
    "user_b": {"type": "bearer", "token": BOB},
}


async def _scan(
    api: NotesApi,
    *,
    destructive: bool = False,
    identities: dict[str, Any] | None = None,
    store: RunStore | None = None,
    **over: Any,
) -> ScanResult:
    config = make_config(
        scan={"stateful": True},
        auth={"identities": IDENTITIES if identities is None else identities},
        safety={"destructive_mode": destructive},
        **over,
    )
    engine = ScanEngine(
        config,
        executor_factory=factory_for(api),
        surface=parse_openapi(SPEC),
        profiles=load_profiles(include=["bola"]),
        phases=[DiscoveryPhase(), BaselinePhase(), StatefulPhase()],
        store=store,
        persist=store is not None,
    )
    return await engine.run()


PHASE_RULES = {"bola.cross_user", "stateful.out-of-order", "stateful.read-after-delete"}


def _findings(result: ScanResult) -> list[Finding]:
    """Findings of the stateful phase (passive header checks also run)."""
    return [f for f in result.findings if f.rule_id in PHASE_RULES]


def _rules(result: ScanResult) -> list[tuple[str, str | None, str | None]]:
    return sorted((f.rule_id, f.method, f.path) for f in _findings(result))


def _notes(result: ScanResult, key: str) -> list[str]:
    return next(c.notes for c in result.coverage if c.key == key)


# ------------------------------------------------------------------ registry


def test_stateful_phase_is_registered_and_gated_by_config() -> None:
    phase = load_optional_phase("stateful")
    assert isinstance(phase, StatefulPhase)
    assert phase.enabled(make_config(scan={"stateful": True}))
    assert not phase.enabled(make_config())


# ------------------------------------------------------------------ true positives


async def test_cross_user_read_is_certain_bola() -> None:
    api = NotesApi(read_bola=True)
    result = await _scan(api)
    assert _rules(result) == [("bola.cross_user", "GET", "/notes/{noteId}")]
    finding = _findings(result)[0]
    assert finding.severity == Severity.HIGH
    assert finding.confidence == Confidence.CERTAIN
    assert finding.location == ParamLocation.PATH and finding.parameter == "noteId"
    assert finding.profile_id == "bola"
    assert "CWE-639" in finding.cwe
    # Evidence: bob's read, the anonymous read and the nonexistent-id control.
    statuses = [e.status for e in finding.evidence.exchanges]
    assert statuses == [200, 401, 404]
    assert (
        finding.evidence.baseline is not None
        and finding.evidence.baseline.status == 200
    )
    assert result.status == ScanStatus.COMPLETED


async def test_cross_user_write_is_detected_through_a_persisted_canary() -> None:
    api = NotesApi(write_bola=True)
    result = await _scan(api)
    assert _rules(result) == [("bola.cross_user", "PATCH", "/notes/{noteId}")]
    finding = _findings(result)[0]
    assert finding.payload and finding.payload.startswith("ck-stateful-")
    victim = next(n for n in api.notes.values() if n["title"] == finding.payload)
    assert victim["owner"] == "alice"


async def test_read_after_delete_is_reported_in_destructive_mode(
    tmp_path: Path,
) -> None:
    api = NotesApi(ghost_reads=True)
    store = RunStore(tmp_path)
    result = await _scan(api, destructive=True, store=store)
    assert ("stateful.read-after-delete", "DELETE", "/notes/{noteId}") in _rules(result)
    finding = next(
        f for f in _findings(result) if f.rule_id == "stateful.read-after-delete"
    )
    assert finding.severity == Severity.MEDIUM and finding.confidence == Confidence.FIRM
    assert [e.status for e in finding.evidence.exchanges][0] == 204
    # The phase deletes only resources the scan created (id 1 is the example id
    # the baseline phase uses for its own benign DELETE).
    deleted = {int(p.rsplit("/", 1)[1]) for p in api.calls("DELETE")} - {BASELINE_ID}
    assert deleted and deleted <= set(api.deleted)
    loaded = store.load_result(result.id)
    assert {f.id for f in loaded.findings} == {f.id for f in result.findings}


async def test_out_of_order_step_on_a_nonexistent_parent() -> None:
    api = NotesApi(orphan_comments=True)
    result = await _scan(api)
    assert _rules(result) == [
        ("stateful.out-of-order", "POST", "/notes/{noteId}/comments")
    ]
    finding = _findings(result)[0]
    assert finding.severity == Severity.LOW and finding.confidence == Confidence.FIRM
    sent = [p for p in api.calls("POST") if p.endswith("/comments")]
    assert "/notes/987654321/comments" in sent


# ------------------------------------------------------------------ false positives


async def test_secure_api_has_no_findings_and_notes_the_tests() -> None:
    api = NotesApi()
    result = await _scan(api, destructive=True)
    assert _findings(result) == []
    assert any(
        "cannot read the owner's resource" in n
        for n in _notes(result, "GET /notes/{noteId}")
    )
    assert any("cannot modify" in n for n in _notes(result, "PATCH /notes/{noteId}"))
    assert any("created id" in n for n in _notes(result, "POST /notes"))


async def test_public_resources_are_not_reported_as_bola() -> None:
    result = await _scan(NotesApi(public=True))
    assert _findings(result) == []
    assert any(
        "readable without credentials" in n
        for n in _notes(result, "GET /notes/{noteId}")
    )


async def test_endpoint_that_ignores_the_id_is_not_compared() -> None:
    result = await _scan(NotesApi(any_id=True, ghost_reads=True), destructive=True)
    assert [
        f
        for f in _findings(result)
        if f.method == "GET" or f.rule_id.startswith("stateful.read")
    ] == []
    assert any(
        "nonexistent id returns the same object" in n
        for n in _notes(result, "GET /notes/{noteId}")
    )


async def test_soft_deleted_resources_are_not_read_after_delete() -> None:
    result = await _scan(NotesApi(soft_delete=True), destructive=True)
    assert _findings(result) == []


async def test_without_a_second_identity_cross_user_tests_are_skipped() -> None:
    api = NotesApi(read_bola=True, write_bola=True)
    result = await _scan(api, identities={"default": IDENTITIES["default"]})
    assert _findings(result) == []
    assert any(
        "need a second identity" in n for n in _notes(result, "GET /notes/{noteId}")
    )
    assert not [
        r for r in api.requests if r.headers.get("authorization") == f"Bearer {BOB}"
    ]


async def test_identical_identities_are_not_used_for_cross_user_tests() -> None:
    api = NotesApi(read_bola=True)
    same = {"default": IDENTITIES["default"], "user_b": IDENTITIES["default"]}
    result = await _scan(api, identities=same)
    assert _findings(result) == []
    assert any("same credentials" in w for w in result.warnings)


async def test_safe_mode_never_deletes_or_patches_foreign_resources() -> None:
    api = NotesApi(orphan_comments=True, ghost_reads=True)
    await _scan(api)
    assert api.calls("DELETE") == []
    patched = {int(p.rsplit("/", 1)[1]) for p in api.calls("PATCH")} - {BASELINE_ID}
    assert patched and patched <= set(api.notes)  # only notes the scan created
    assert "/notes/987654321" not in api.calls("PATCH")


async def test_no_chain_means_no_requests() -> None:
    spec_api = NotesApi()
    config = make_config(scan={"stateful": True}, auth={"identities": IDENTITIES})
    surface = parse_openapi({**SPEC, "paths": {"/notes": SPEC["paths"]["/notes"]}})
    engine = ScanEngine(
        config,
        executor_factory=factory_for(spec_api),
        surface=surface,
        profiles=[],
        phases=[DiscoveryPhase(), BaselinePhase(), StatefulPhase()],
        persist=False,
    )
    result = await engine.run()
    assert _findings(result) == []
    assert len(spec_api.requests) == 1  # the baseline only


# ------------------------------------------------------------------ unit helpers


def _endpoint(method: str, path: str) -> Endpoint:
    return Endpoint(method=method, path=path)


def test_build_chains_links_collection_items_and_dependents() -> None:
    endpoints = [
        _endpoint("POST", "/pets"),
        _endpoint("GET", "/pets/{petId}"),
        _endpoint("PUT", "/pets/{petId}"),
        _endpoint("PATCH", "/pets/{petId}"),
        _endpoint("DELETE", "/pets/{petId}"),
        _endpoint("POST", "/pets/{petId}/vaccinations"),
        _endpoint("GET", "/pets/{petId}/vaccinations"),
        _endpoint("POST", "/owners"),  # no item read: no chain
        _endpoint("POST", "/pets/{petId}"),  # not a collection create
    ]
    chains = build_chains(endpoints)
    assert len(chains) == 1
    chain = chains[0]
    assert chain.id_param == "petId" and chain.resource == "pets"
    assert [e.method for e in chain.updates] == ["PATCH", "PUT"]
    assert chain.delete is not None and chain.delete.method == "DELETE"
    assert [e.key for e in chain.dependents] == ["POST /pets/{petId}/vaccinations"]
    assert find_chain(chains, endpoints[5]) is chain
    assert find_chain(chains, endpoints[0]) is None
    loose = build_chains(
        [_endpoint("POST", "/coupons"), _endpoint("POST", "/coupons/{code}/redeem")],
        require_read=False,
    )
    assert len(loose) == 1 and loose[0].read is None and loose[0].dependents


def _created(payload: Any, status: int = 201, **headers: str) -> Exchange:
    spec = RequestSpec(method="POST", path="/pets")
    return Exchange(
        spec=spec,
        response=ResponseRecord(
            status=status,
            body=json.dumps(payload),
            headers=[("content-type", "application/json"), *headers.items()],
        ),
    )


def test_extract_id_matches_names_exactly() -> None:
    assert extract_id(_created({"id": 5}), "petId", "pets") == "5"
    assert extract_id(_created({"petId": "p-1", "id": 9}), "petId", "pets") == "p-1"
    assert extract_id(_created({"pet_id": "p-2"}), "petId", "pets") == "p-2"
    assert extract_id(_created({"data": {"uuid": "u-1"}}), "petId", "pets") == "u-1"
    assert extract_id(_created({"pet": {"id": 3}}), "petId", "pets") == "3"
    # Similar-looking keys never count.
    assert (
        extract_id(_created({"paid": 1, "valid": True, "video": "v"}), "petId", "pets")
        is None
    )
    assert extract_id(_created({"id": "../../etc"}), "petId", "pets") is None
    assert extract_id(_created({"id": True}), "petId", "pets") is None
    assert extract_id(_created({}, location="/pets/42"), "petId", "pets") == "42"


def test_nonexistent_id_keeps_the_shape() -> None:
    assert nonexistent_id("12") == "987654321"
    assert nonexistent_id("987654321") != "987654321"
    assert nonexistent_id("3fa85f64-5717-4562-b3fc-2c963f66afa6").count("-") == 4
    other = nonexistent_id("pet-abc")
    assert other != "pet-abc" and other.startswith("ck-missing-")


def test_object_comparison_and_soft_delete() -> None:
    a = _created({"id": 1, "name": "rex"}, status=200)
    assert same_object(a, a)
    assert not same_object(_created({"error": "nope"}, status=404), a)
    assert looks_soft_deleted(_created({"id": 1, "deleted": True}, status=200))
    assert looks_soft_deleted(_created({"id": 1, "status": "archived"}, status=200))
    assert not looks_soft_deleted(_created({"id": 1, "deleted": False}, status=200))
    assert not looks_soft_deleted(a)
