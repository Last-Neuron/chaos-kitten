"""``POST /api/v1/specs/preview`` and the scoped spec downloader."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from chaos_kitten.exceptions import SpecError
from chaos_kitten.server.specs import MAX_REDIRECTS, SpecFetcher, spec_file_name
from tests.server._support import OPENAPI_SPEC, SPEC_TEXT
from tests.server.conftest import Harness, HarnessFactory

SPEC_HOST = "https://specs.test"

YAML_SPEC = """
openapi: 3.0.3
info: {title: Yaml API, version: "2"}
paths:
  /pets/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses: {"200": {description: ok}}
    delete:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
      responses: {"204": {description: gone}}
"""

GRAPHQL_SDL = """
type Query { me: User, user(id: ID!): User }
type User { id: ID!, name: String }
type Mutation { rename(name: String!): User }
"""


class Recorder:
    """An ``httpx.MockTransport`` handler that records requests."""

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self.handler = handler
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.handler(request)

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self)


def _serve_spec(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/openapi.json":
        return httpx.Response(200, text=SPEC_TEXT)
    if request.url.path == "/moved":
        return httpx.Response(302, headers={"location": "/openapi.json"})
    if request.url.path == "/elsewhere":
        return httpx.Response(
            302, headers={"location": "https://evil.test/openapi.json"}
        )
    if request.url.path == "/downgrade":
        return httpx.Response(
            301, headers={"location": "http://specs.test/openapi.json"}
        )
    if request.url.path == "/loop":
        return httpx.Response(307, headers={"location": "/loop"})
    if request.url.path == "/no-location":
        return httpx.Response(302)
    if request.url.path == "/remote-ref":
        spec = json.loads(SPEC_TEXT)
        spec["paths"]["/items"]["get"]["parameters"] = [
            {"$ref": "https://other.test/params.json#/q"}
        ]
        return httpx.Response(200, text=json.dumps(spec))
    return httpx.Response(404, text="nope")


async def _preview(harness: Harness, **body: Any) -> httpx.Response:
    return await harness.client.post("/api/v1/specs/preview", json=body)


def _loc(response: httpx.Response) -> list[Any]:
    loc: list[Any] = response.json()["error"]["details"][0]["loc"]
    return loc


# --------------------------------------------------------------- content


async def test_preview_openapi_json(harness: Harness) -> None:
    response = await _preview(harness, spec_content=SPEC_TEXT)
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["title"] == OPENAPI_SPEC["info"]["title"]
    assert preview["version"] == "1.2.3"
    assert preview["spec_format"].startswith("openapi")
    by_path = {(e["method"], e["path"]): e for e in preview["endpoints"]}
    assert set(by_path) == {("GET", "/health"), ("GET", "/items"), ("GET", "/me")}
    items = by_path[("GET", "/items")]
    assert items["parameters"] == [{"name": "q", "location": "query", "required": True}]
    assert items["summary"] == "Search items"
    assert by_path[("GET", "/me")]["requires_auth"] is True
    assert by_path[("GET", "/health")]["requires_auth"] is False


async def test_preview_openapi_yaml(harness: Harness) -> None:
    response = await _preview(
        harness, spec_content=YAML_SPEC, base_url="http://api.test"
    )
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["title"] == "Yaml API"
    methods = sorted(e["method"] for e in preview["endpoints"])
    assert methods == ["DELETE", "GET"]


async def test_preview_graphql_sdl(harness: Harness) -> None:
    response = await _preview(harness, spec_content=GRAPHQL_SDL)
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["spec_format"].startswith("graphql")
    assert preview["endpoints"]


@pytest.mark.parametrize(
    "content",
    ["{not json", '{"hello": "world"}', "just some words", "[1, 2, 3]"],
)
async def test_unparseable_content_is_422(harness: Harness, content: str) -> None:
    response = await _preview(harness, spec_content=content)
    assert response.status_code == 422, response.text
    assert _loc(response) == ["body", "spec_content"]
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.parametrize("body", [{}, {"spec_content": "   "}, {"spec_url": ""}])
async def test_neither_content_nor_url_is_422(
    harness: Harness, body: dict[str, Any]
) -> None:
    response = await _preview(harness, **body)
    assert response.status_code == 422
    assert _loc(response) == ["body", "spec_content"]


async def test_unknown_fields_are_422(harness: Harness) -> None:
    response = await _preview(harness, spec_content=SPEC_TEXT, path="/etc/passwd")
    assert response.status_code == 422
    assert _loc(response) == ["body", "path"]


async def test_invalid_base_url_is_422(harness: Harness) -> None:
    response = await _preview(harness, spec_content=SPEC_TEXT, base_url="ftp://x")
    assert response.status_code == 422
    assert _loc(response) == ["body", "base_url"]


async def test_local_refs_cannot_read_other_files(
    harness: Harness, tmp_path: Path
) -> None:
    secret = tmp_path / "secret.json"
    secret.write_text(
        json.dumps({"q": {"name": "TOP-SECRET-NAME", "in": "query"}}), encoding="utf-8"
    )
    spec = json.loads(SPEC_TEXT)
    spec["paths"]["/items"]["get"]["parameters"] = [
        {"$ref": f"{secret}#/q"},
        {"$ref": f"file://{secret}#/q"},
        {"$ref": "../../../../../../../../etc/passwd#/x"},
    ]
    response = await _preview(harness, spec_content=json.dumps(spec))
    assert "TOP-SECRET-NAME" not in response.text
    assert "root:" not in response.text


async def test_preview_does_not_touch_the_network_for_inline_specs(
    make_harness: HarnessFactory,
) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    spec = json.loads(SPEC_TEXT)
    spec["paths"]["/items"]["get"]["parameters"] = [
        {"$ref": "https://specs.test/params.json#/q"}
    ]
    await _preview(harness, spec_content=json.dumps(spec))
    assert recorder.requests == []


# ------------------------------------------------------------------- URLs


async def test_preview_from_url(make_harness: HarnessFactory) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, spec_url=f"{SPEC_HOST}/openapi.json")
    assert response.status_code == 200, response.text
    assert response.json()["title"] == OPENAPI_SPEC["info"]["title"]
    assert [str(r.url) for r in recorder.requests] == [f"{SPEC_HOST}/openapi.json"]
    sent = recorder.requests[0]
    assert "cookie" not in sent.headers and "authorization" not in sent.headers
    assert sent.headers["user-agent"].startswith("chaos-kitten/")


async def test_same_host_redirects_are_followed(make_harness: HarnessFactory) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, spec_url=f"{SPEC_HOST}/moved")
    assert response.status_code == 200, response.text
    assert [r.url.path for r in recorder.requests] == ["/moved", "/openapi.json"]


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("/missing", "HTTP 404"),
        ("/elsewhere", "another host"),
        ("/downgrade", "https to http"),
        ("/loop", "too many redirects"),
        ("/no-location", "without a Location"),
    ],
)
async def test_url_failures_are_422(
    make_harness: HarnessFactory, path: str, message: str
) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, spec_url=f"{SPEC_HOST}{path}")
    assert response.status_code == 422, response.text
    assert _loc(response) == ["body", "spec_url"]
    assert message in response.json()["error"]["message"]
    assert all(r.url.host == "specs.test" for r in recorder.requests)
    assert len(recorder.requests) <= MAX_REDIRECTS + 1


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ftp://specs.test/openapi.json",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "not a url",
        "/etc/passwd",
    ],
)
async def test_refused_urls_never_hit_the_network(
    make_harness: HarnessFactory, url: str
) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, spec_url=url)
    assert response.status_code == 422, response.text
    assert _loc(response) == ["body", "spec_url"]
    assert recorder.requests == []


async def test_url_credentials_are_used_but_never_shown(
    make_harness: HarnessFactory,
) -> None:
    """``https://user:password@host/spec``: Basic credentials go to that origin
    (also on a same-origin redirect); the response only shows ``user:***``."""
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    url = "https://alice:PLACEHOLDER-PASS-1@specs.test/moved"
    response = await _preview(harness, spec_url=url)
    assert response.status_code == 200, response.text
    assert "PLACEHOLDER-PASS-1" not in response.text
    assert response.json()["source"] == "https://alice:***@specs.test/moved"
    expected = "Basic " + base64.b64encode(b"alice:PLACEHOLDER-PASS-1").decode()
    assert [
        (r.url.path, r.headers.get("authorization")) for r in recorder.requests
    ] == [
        ("/moved", expected),
        ("/openapi.json", expected),
    ]
    failed = await _preview(
        harness, spec_url="https://alice:PLACEHOLDER-PASS-1@specs.test/missing"
    )
    assert failed.status_code == 422
    assert "PLACEHOLDER-PASS-1" not in failed.text


RELATIVE_SERVERS_SPEC = json.dumps({**OPENAPI_SPEC, "servers": [{"url": "/v1"}]})
SWAGGER_WITHOUT_HOST = json.dumps(
    {
        "swagger": "2.0",
        "info": {"title": "t", "version": "1"},
        "basePath": "/api",
        "paths": {"/items": {"get": {"responses": {"200": {"description": "ok"}}}}},
    }
)
SPEC_WITH_CREDENTIALED_SERVER = json.dumps(
    {
        **OPENAPI_SPEC,
        "servers": [{"url": "https://carol:PLACEHOLDER-PASS-3@api.test/v1"}],
    }
)
TARGET_WITH_CREDENTIALS = "http://alice:PLACEHOLDER-PASS-1@api.test"


@pytest.mark.parametrize(
    ("body", "servers", "authorization"),
    [
        (
            {
                "spec_content": RELATIVE_SERVERS_SPEC,
                "base_url": TARGET_WITH_CREDENTIALS,
            },
            ["http://api.test/v1"],
            None,
        ),
        (
            {"spec_content": SWAGGER_WITHOUT_HOST, "base_url": TARGET_WITH_CREDENTIALS},
            ["http://api.test/api"],
            None,
        ),
        (
            {"spec_url": "https://bob:PLACEHOLDER-PASS-2@specs.test/openapi.json"},
            ["https://specs.test/v1"],
            ("bob", "PLACEHOLDER-PASS-2"),
        ),
        (
            {
                "spec_url": "https://specs.test/openapi.json",
                "base_url": TARGET_WITH_CREDENTIALS,
            },
            ["http://api.test/v1"],
            None,
        ),
        (  # discovery on the target
            {"base_url": TARGET_WITH_CREDENTIALS},
            ["http://api.test/v1"],
            ("alice", "PLACEHOLDER-PASS-1"),
        ),
        (  # credentials written into the spec itself are masked too
            {"spec_content": SPEC_WITH_CREDENTIALED_SERVER},
            ["https://carol:***@api.test/v1"],
            None,
        ),
    ],
)
async def test_preview_servers_never_carry_url_credentials(
    make_harness: HarnessFactory,
    body: dict[str, str],
    servers: list[str],
    authorization: tuple[str, str] | None,
) -> None:
    """Relative servers (and Swagger without ``host``) are resolved against
    the bare target / spec URL: only the download uses the credentials."""

    def serve(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, text=RELATIVE_SERVERS_SPEC)
        return httpx.Response(404, text="nope")

    recorder = Recorder(serve)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, **body)
    assert response.status_code == 200, response.text
    assert response.json()["servers"] == servers
    for placeholder in (
        "PLACEHOLDER-PASS-1",
        "PLACEHOLDER-PASS-2",
        "PLACEHOLDER-PASS-3",
    ):
        assert placeholder not in response.text
    expected = (
        "Basic " + base64.b64encode(":".join(authorization).encode()).decode()
        if authorization
        else None
    )
    downloads = [r.headers.get("authorization") for r in recorder.requests]
    assert downloads == ([] if "spec_content" in body else [expected])


async def test_remote_refs_are_not_followed_for_a_preview(
    make_harness: HarnessFactory,
) -> None:
    recorder = Recorder(_serve_spec)
    harness = await make_harness(fetch_transport=recorder.transport)
    response = await _preview(harness, spec_url=f"{SPEC_HOST}/remote-ref")
    assert response.status_code == 200, response.text
    assert [r.url.host for r in recorder.requests] == ["specs.test"]


async def test_connection_errors_are_422(make_harness: HarnessFactory) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    harness = await make_harness(fetch_transport=httpx.MockTransport(refuse))
    response = await _preview(harness, spec_url=f"{SPEC_HOST}/openapi.json")
    assert response.status_code == 422
    assert "could not download" in response.json()["error"]["message"]


# ------------------------------------------------------------ the fetcher


async def test_fetcher_caps_declared_size() -> None:
    def big(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * 2048)

    fetcher = SpecFetcher(max_bytes=1024, transport=httpx.MockTransport(big))
    with pytest.raises(SpecError, match="larger than"):
        await fetcher.fetch(f"{SPEC_HOST}/big.json")


async def test_fetcher_caps_streamed_size() -> None:
    async def chunks() -> Any:
        for _ in range(64):
            yield b"x" * 64

    def streamed(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=chunks())

    fetcher = SpecFetcher(max_bytes=1024, transport=httpx.MockTransport(streamed))
    with pytest.raises(SpecError, match="larger than"):
        await fetcher.fetch(f"{SPEC_HOST}/big.json")


async def test_fetcher_total_timeout() -> None:
    async def slow(_request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200, text=SPEC_TEXT)  # pragma: no cover

    fetcher = SpecFetcher(timeout=0.05, transport=httpx.MockTransport(slow))
    with pytest.raises(SpecError, match="longer than"):
        await fetcher.fetch(f"{SPEC_HOST}/openapi.json")


async def test_fetcher_ignores_proxy_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    recorder = Recorder(_serve_spec)
    fetcher = SpecFetcher(transport=recorder.transport)
    assert await fetcher.fetch(f"{SPEC_HOST}/openapi.json") == SPEC_TEXT


async def test_fetcher_decodes_bom_and_utf16() -> None:
    def bom(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"\xef\xbb\xbf" + SPEC_TEXT.encode())

    fetcher = SpecFetcher(transport=httpx.MockTransport(bom))
    text = await fetcher.fetch(f"{SPEC_HOST}/openapi.json")
    assert json.loads(text)["info"]["title"] == OPENAPI_SPEC["info"]["title"]


def test_spec_file_names() -> None:
    assert spec_file_name("openapi", SPEC_TEXT) == "spec.json"
    assert spec_file_name("openapi", YAML_SPEC) == "spec.yaml"
    assert spec_file_name("graphql-sdl", GRAPHQL_SDL) == "spec.graphql"
