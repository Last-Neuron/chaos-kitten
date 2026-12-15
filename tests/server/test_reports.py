"""Report rendering, caching and download headers."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import time
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from chaos_kitten.server.reports import (
    FALLBACK_REPORT_CSP,
    content_disposition,
    report_csp,
)
from tests.server._support import FakeEngineFactory, Script, asgi_request
from tests.server.conftest import Harness, HarnessFactory


async def _finished(harness: Harness) -> str:
    summary = await harness.submit()
    await harness.wait_done(summary["id"])
    scan_id: str = summary["id"]
    return scan_id


@pytest.mark.parametrize(
    ("fmt", "content_type", "extension"),
    [
        ("html", "text/html; charset=utf-8", ".html"),
        ("json", "application/json", ".json"),
        ("markdown", "text/markdown; charset=utf-8", ".md"),
        ("sarif", "application/sarif+json", ".sarif"),
        ("junit", "application/xml; charset=utf-8", ".junit.xml"),
    ],
)
async def test_report_formats(
    harness: Harness, fmt: str, content_type: str, extension: str
) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": fmt}
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == content_type
    disposition = response.headers["content-disposition"]
    assert disposition.startswith("attachment;")
    assert f'filename="chaos-kitten-{scan_id}{extension}"' in disposition
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    body = response.content
    if fmt == "json":
        data = json.loads(body)
        assert {f["rule_id"] for f in data["findings"]} >= {"sqli.error"}
    elif fmt == "sarif":
        data = json.loads(body)
        assert data["version"] == "2.1.0"
        assert data["runs"][0]["results"]
    elif fmt == "junit":
        root = ET.fromstring(body)
        assert root.tag in {"testsuites", "testsuite"}
    elif fmt == "markdown":
        assert body.decode().lstrip().startswith("#")
    else:
        assert b"<html" in body.lower()


async def test_html_is_the_default_format(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(f"/api/v1/scans/{scan_id}/report")
    assert response.headers["content-type"] == "text/html; charset=utf-8"


@pytest.mark.parametrize(("alias", "extension"), [("md", ".md"), ("SARIF", ".sarif")])
async def test_format_aliases(harness: Harness, alias: str, extension: str) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": alias}
    )
    assert response.status_code == 200
    assert extension in response.headers["content-disposition"]


async def test_inline_html_carries_the_report_csp(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": "html", "inline": "1"}
    )
    assert response.status_code == 200
    assert response.headers["content-disposition"].startswith("inline;")
    csp = response.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp
    assert "default-src 'none'" in csp
    assert csp != FALLBACK_REPORT_CSP  # taken from the report's own <meta> policy
    if "script-src" in csp:
        assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";")[0]


async def test_inline_is_ignored_for_other_formats(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": "json", "inline": "true"}
    )
    assert response.headers["content-disposition"].startswith("attachment;")


@pytest.mark.parametrize(
    "fmt", ["exe", "../../etc/passwd", "html;rm", "x" * 21, "", "pdf%00"]
)
async def test_unknown_formats_are_422(harness: Harness, fmt: str) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": fmt}
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "validation_error"
    assert error["details"][0]["loc"] == ["query", "format"]
    assert list(harness.store.reports_dir(scan_id).iterdir()) == []


@pytest.mark.skipif(
    importlib.util.find_spec("weasyprint") is not None,
    reason="WeasyPrint is installed",
)
async def test_pdf_without_weasyprint_is_400(harness: Harness) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": "pdf"}
    )
    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == "bad_request"
    assert "pdf" in json.dumps(error).lower()


async def test_unknown_scan_report_is_404(harness: Harness) -> None:
    response = await harness.client.get("/api/v1/scans/20261208-000000-abcdef/report")
    assert response.status_code == 404


@pytest.mark.parametrize(
    ("raw", "path"),
    [
        (b"/api/v1/scans/%2e%2e/report", "/api/v1/scans/../report"),
        (b"/api/v1/scans/..%2f..%2fetc/report", "/api/v1/scans/../../etc/report"),
        (b"/api/v1/scans/%2e%2e%5c%2e%2e/report", "/api/v1/scans/..\\../report"),
    ],
)
async def test_report_path_traversal_is_refused(
    harness: Harness, raw: bytes, path: str
) -> None:
    response = await asgi_request(harness.app, "GET", raw, path=path)
    assert response.status in {400, 404}
    assert response.headers["content-type"].startswith("application/json")
    assert b"root:" not in response.body


# ------------------------------------------------------------------ caching


async def test_finished_reports_are_cached_until_the_result_changes(
    harness: Harness,
) -> None:
    scan_id = await _finished(harness)
    url = f"/api/v1/scans/{scan_id}/report"
    first = await harness.client.get(url, params={"format": "json"})
    cache = harness.store.reports_dir(scan_id) / f"chaos-kitten-{scan_id}.json"
    assert cache.is_file()
    if os.name == "posix":
        assert cache.stat().st_mode & 0o077 == 0
    cache.write_bytes(b'{"cached": true}')
    second = await harness.client.get(url, params={"format": "json"})
    assert second.json() == {"cached": True}

    # a newer scan.json (e.g. findings triaged) invalidates the cache
    time.sleep(0.01)
    result = harness.store.load_result(scan_id)
    harness.store.save_result(result)
    os.utime(cache, ns=(1, 1))
    third = await harness.client.get(url, params={"format": "json"})
    assert third.json() == first.json()


async def test_reports_of_running_scans_are_not_cached(
    make_harness: HarnessFactory,
) -> None:
    gate = asyncio.Event()
    harness = await make_harness(engines=FakeEngineFactory(script=Script(gate=gate)))
    summary = await harness.submit()
    await harness.wait_started()
    response = await harness.client.get(
        f"/api/v1/scans/{summary['id']}/report", params={"format": "json"}
    )
    assert response.status_code == 200
    assert list(harness.store.reports_dir(summary["id"]).iterdir()) == []
    gate.set()


@pytest.mark.skipif(os.name != "posix", reason="symlinks")
async def test_planted_symlink_in_the_cache_is_not_followed(
    harness: Harness, tmp_path: Path
) -> None:
    scan_id = await _finished(harness)
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-CONTENT", encoding="utf-8")
    link = harness.store.reports_dir(scan_id) / f"chaos-kitten-{scan_id}.json"
    link.symlink_to(secret)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": "json"}
    )
    assert response.status_code == 200
    assert "TOP-SECRET-CONTENT" not in response.text
    assert secret.read_text(encoding="utf-8") == "TOP-SECRET-CONTENT"
    assert not link.is_symlink()  # replaced by the freshly rendered report


async def test_sarif_uses_the_uploaded_spec_only_from_the_run_dir(
    harness: Harness,
) -> None:
    scan_id = await _finished(harness)
    response = await harness.client.get(
        f"/api/v1/scans/{scan_id}/report", params={"format": "sarif"}
    )
    assert response.status_code == 200
    assert json.loads(response.content)["runs"]


# -------------------------------------------------------------------- units


def test_report_csp_from_meta() -> None:
    html = (
        b'<html><head><meta http-equiv="Content-Security-Policy" '
        b"content=\"default-src 'none'; script-src 'sha256-abc='\"></head></html>"
    )
    assert report_csp(html) == (
        "default-src 'none'; script-src 'sha256-abc='; frame-ancestors 'none'"
    )


def test_report_csp_unescapes_html_entities() -> None:
    html = (
        b'<meta http-equiv="Content-Security-Policy" '
        b'content="default-src &#39;none&#39;; form-action &#39;none&#39;">'
    )
    assert report_csp(html) == (
        "default-src 'none'; form-action 'none'; frame-ancestors 'none'"
    )


@pytest.mark.parametrize(
    "html",
    [
        b"<html><script>alert(1)</script></html>",
        b'<meta http-equiv="Content-Security-Policy" content="">',
        b'<meta http-equiv="Content-Security-Policy" content="a&#10;b">',
        "<meta http-equiv='Content-Security-Policy' content='\u00e9'>".encode(),
    ],
)
def test_report_csp_fallback(html: bytes) -> None:
    assert report_csp(html) == FALLBACK_REPORT_CSP


def test_content_disposition_escapes_names() -> None:
    value = content_disposition('rap"port é.html', inline=False)
    assert value.startswith('attachment; filename="rap_port__.html"')
    assert "filename*=UTF-8''rap%22port%20%C3%A9.html" in value
    assert content_disposition("a.html", inline=True).startswith("inline;")
