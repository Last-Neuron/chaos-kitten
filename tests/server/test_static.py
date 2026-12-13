"""Dashboard hosting: SPA fallback, caching, traversal defenses, the not-built page."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from chaos_kitten.server.static import IMMUTABLE, REVALIDATE, StaticSite
from tests.server._support import asgi_request
from tests.server.conftest import Harness, HarnessFactory

INDEX_MARKER = "<div id=root>"


async def test_index_is_served(harness: Harness) -> None:
    response = await harness.client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert INDEX_MARKER in response.text
    assert response.headers["cache-control"] == REVALIDATE
    assert response.headers["etag"]


@pytest.mark.parametrize(
    "path",
    ["/scans", "/scans/20261208-000000-abcdef", "/new", "/settings?x=1", "/index.html"],
)
async def test_client_side_routes_fall_back_to_index(
    harness: Harness, path: str
) -> None:
    response = await harness.client.get(path)
    assert response.status_code == 200
    assert INDEX_MARKER in response.text
    assert response.headers["content-type"].startswith("text/html")


async def test_assets_are_immutable(harness: Harness) -> None:
    js = await harness.client.get("/assets/index-abc123.js")
    assert js.status_code == 200
    assert js.headers["cache-control"] == IMMUTABLE
    assert js.headers["content-type"].startswith("text/javascript")
    assert js.text == "console.log('meow')"
    css = await harness.client.get("/assets/index-abc123.css")
    assert css.headers["content-type"].startswith("text/css")


async def test_missing_assets_are_404_not_index(harness: Harness) -> None:
    response = await harness.client.get("/assets/index-deadbeef.js")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"
    assert INDEX_MARKER not in response.text


async def test_top_level_files_are_revalidated(harness: Harness) -> None:
    response = await harness.client.get("/favicon.png")
    assert response.status_code == 200
    assert response.headers["content-type"] == "image/png"
    assert response.headers["cache-control"] == REVALIDATE


async def test_etag_revalidation(harness: Harness) -> None:
    first = await harness.client.get("/assets/index-abc123.js")
    etag = first.headers["etag"]
    second = await harness.client.get(
        "/assets/index-abc123.js", headers={"If-None-Match": f'"other", {etag}'}
    )
    assert second.status_code == 304
    assert second.content == b""
    assert second.headers["etag"] == etag
    changed = await harness.client.get(
        "/assets/index-abc123.js", headers={"If-None-Match": '"stale"'}
    )
    assert changed.status_code == 200


async def test_head_requests(harness: Harness) -> None:
    response = await harness.client.head("/assets/index-abc123.js")
    assert response.status_code == 200
    assert response.content == b""
    assert int(response.headers["content-length"]) == len("console.log('meow')")


async def test_other_methods_on_pages_are_405(harness: Harness) -> None:
    response = await harness.client.post("/", content=b"")
    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


async def test_dotfiles_are_never_served(harness: Harness) -> None:
    response = await harness.client.get("/.gitkeep")
    assert response.status_code == 200
    assert INDEX_MARKER in response.text  # SPA fallback, not the file


@pytest.mark.parametrize(
    ("raw", "path"),
    [
        (b"/../../etc/passwd", "/../../etc/passwd"),
        (b"/%2e%2e/%2e%2e/etc/passwd", "/../../etc/passwd"),
        (b"/assets/../../secret.txt", "/assets/../../secret.txt"),
        (b"/assets/..%2f..%2fsecret.txt", "/assets/../../secret.txt"),
        (b"/assets/%2e%2e%5c%2e%2e%5csecret.txt", "/assets/..\\..\\secret.txt"),
        (b"/..%5csecret.txt", "/..\\secret.txt"),
        (b"/secret.txt%00.js", "/secret.txt\x00.js"),
        (b"//etc/passwd", "//etc/passwd"),
        (b"/C:/Windows/win.ini", "/C:/Windows/win.ini"),
    ],
)
async def test_path_traversal_is_refused(
    harness: Harness, raw: bytes, path: str
) -> None:
    secret = harness.settings.resolved_static_dir().parent / "secret.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")
    response = await asgi_request(harness.app, "GET", raw, path=path)
    assert b"TOP-SECRET" not in response.body
    assert b"root:" not in response.body
    assert response.status in {200, 404}  # SPA page or a 404, never the file


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
async def test_symlinks_out_of_the_static_dir_are_refused(
    harness: Harness, tmp_path: Path
) -> None:
    secret = tmp_path / "outside.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")
    static = harness.settings.resolved_static_dir()
    (static / "leak.txt").symlink_to(secret)
    (static / "assets" / "leak.js").symlink_to(secret)
    page = await harness.client.get("/leak.txt")
    assert "TOP-SECRET" not in page.text
    asset = await harness.client.get("/assets/leak.js")
    assert asset.status_code == 404
    assert "TOP-SECRET" not in asset.text


async def test_unknown_api_paths_are_never_the_spa(harness: Harness) -> None:
    for path in ("/api/v1/nope", "/api/v2/scans", "/api/"):
        response = await harness.client.get(path)
        assert response.status_code == 404
        assert response.headers["content-type"].startswith("application/json")
    post = await harness.client.post("/api/v1/unknown", json={})
    assert post.status_code == 404
    wrong_method = await harness.client.post("/api/v1/scans/20261208-000000-abcdef")
    assert wrong_method.status_code == 405


async def test_missing_build_shows_the_build_instructions(
    make_harness: HarnessFactory, tmp_path: Path
) -> None:
    empty = tmp_path / "empty-static"
    empty.mkdir()
    (empty / ".gitkeep").write_text("", encoding="utf-8")
    harness = await make_harness(static_dir=empty)
    for path in ("/", "/scans/abc"):
        response = await harness.client.get(path)
        assert response.status_code == 200
        assert (
            "cd dashboard &amp;&amp; npm ci &amp;&amp; npm run build" in response.text
        )
        assert "/api/v1/health" in response.text
        assert response.headers["content-security-policy"]
    asset = await harness.client.get("/assets/index-abc123.js")
    assert asset.status_code == 404
    api = await harness.client.get("/api/v1/health")
    assert api.status_code == 200 and api.json()["status"] == "ok"
    scans = await harness.client.get("/api/v1/scans")
    assert scans.status_code == 200


async def test_nonexistent_static_dir_still_serves_the_api(
    make_harness: HarnessFactory, tmp_path: Path
) -> None:
    harness = await make_harness(static_dir=tmp_path / "does-not-exist")
    page = await harness.client.get("/")
    assert "npm run build" in page.text
    assert (await harness.client.get("/api/v1/health")).status_code == 200


def test_static_site_resolve(static_dir: Path) -> None:
    site = StaticSite(static_dir)
    assert site.built
    assert (
        site.resolve("/assets/index-abc123.js")
        == (static_dir / "assets" / "index-abc123.js").resolve()
    )
    for bad in ("", "/", "/.gitkeep", "/assets/", "/a/../index.html", "/x\\y", "/a:b"):
        assert site.resolve(bad) is None, bad
    assert site.resolve("/assets") is None  # a directory, not a file
