"""curl PoC generation: shell safety, curl-option safety, credential masking."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from chaos_kitten.models import (
    Evidence,
    Exchange,
    FilePart,
    Finding,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestRecord,
    RequestSpec,
    Severity,
)
from chaos_kitten.reporting.poc import curl_command, finding_poc, placeholders_in
from tests.reporting.samples import (
    FORGED_JWT,
    REAL_PASSWORD,
    REAL_SESSION,
    REAL_TOKEN,
    make_exchange,
)

HOSTILE_PAYLOADS = [
    "'; touch pwned; echo '",
    "$(touch pwned)",
    "`touch pwned`",
    "a\nb; touch pwned",
    "x && touch pwned || touch pwned",
    "| touch pwned",
    '"; touch pwned; "',
    "${IFS}touch${IFS}pwned",
    "\\'; touch pwned #",
    "ünïcødé 🐱 \u202e",
    "!$ !! !-1",
    "@/etc/passwd",
    "-o/tmp/pwned",
]


def record(
    method: str = "GET",
    url: str = "https://api.example/x",
    headers: list[tuple[str, str]] | None = None,
    body: str = "",
) -> RequestRecord:
    return RequestRecord(method=method, url=url, headers=headers or [], body=body)


def argv(cmd: str) -> list[str]:
    """How a POSIX shell tokenises ``cmd`` (variables left unexpanded)."""
    return shlex.split(cmd.replace(" \\\n  ", " "))


BASH = shutil.which("bash")


def run_in_bash(cmd: str, cwd: Path, env: dict[str, str] | None = None) -> list[str]:
    """Execute ``cmd`` with ``curl`` replaced by an argv dumper; return argv."""
    script = "curl() { printf '%s\\0' \"$@\"; }\n" + cmd + "\n"
    proc = subprocess.run(
        [BASH or "bash", "--noprofile", "--norc", "-c", script],
        cwd=cwd,
        env={"PATH": "/usr/bin:/bin", **(env or {})},
        capture_output=True,
        timeout=10,
        check=True,
    )
    return proc.stdout.decode("utf-8", "surrogateescape").split("\0")[:-1]


# ------------------------------------------------------------- shell safety


@pytest.mark.parametrize("payload", HOSTILE_PAYLOADS)
def test_hostile_payloads_are_single_shell_words(payload: str) -> None:
    rec = record(
        "POST",
        "https://api.example/search?q=" + payload.replace("\n", "%0A"),
        headers=[("X-Probe", payload.replace("\n", " "))],
        body=payload,
    )
    words = argv(curl_command(rec))
    assert words[0] == "curl"
    assert payload in words  # body survives as exactly one argument
    assert "X-Probe: " + payload.replace("\n", " ") in words
    assert not any(w in ("touch", "pwned", ";", "&&", "|") for w in words)


@pytest.mark.skipif(BASH is None, reason="bash not available")
@pytest.mark.parametrize("payload", HOSTILE_PAYLOADS)
@pytest.mark.parametrize("multiline", [False, True])
def test_command_executes_without_side_effects(
    payload: str, multiline: bool, tmp_path: Path
) -> None:
    rec = record(
        "PUT",
        "https://api.example/items/1",
        headers=[("Authorization", f"Bearer {REAL_TOKEN}"), ("X-Probe", "v")],
        body=payload,
    )
    cmd = curl_command(rec, multiline=multiline)
    got = run_in_bash(cmd, tmp_path, env={"CHAOS_TOKEN": "tok-123"})
    assert list(tmp_path.iterdir()) == []  # nothing was executed
    assert got[:3] == ["-X", "PUT", "https://api.example/items/1"]
    assert "Authorization: Bearer tok-123" in got
    assert got[-2:] == ["--data-raw", payload]


@pytest.mark.skipif(BASH is None, reason="bash not available")
def test_json_body_placeholders_expand_to_valid_json(tmp_path: Path) -> None:
    body = json.dumps({"email": "a@b.example", "password": REAL_PASSWORD, "n": 1})
    cmd = curl_command(
        record(
            "POST",
            "https://api.example/login",
            [("Content-Type", "application/json")],
            body,
        )
    )
    assert REAL_PASSWORD not in cmd
    got = run_in_bash(cmd, tmp_path, env={"CHAOS_PASSWORD": "pw-from-env"})
    data = json.loads(got[got.index("--data-raw") + 1])
    assert data == {"email": "a@b.example", "password": "pw-from-env", "n": 1}


# ------------------------------------------------------------- curl options


def test_body_uses_data_raw_never_file_reading_options() -> None:
    cmd = curl_command(record("POST", body="@/etc/passwd"))
    words = argv(cmd)
    assert words[-2:] == ["--data-raw", "@/etc/passwd"]
    for forbidden in (
        "-d",
        "--data",
        "--data-binary",
        "--data-urlencode",
        "-F",
        "-K",
        "-o",
    ):
        assert forbidden not in words


def test_invalid_header_names_are_dropped() -> None:
    cmd = curl_command(
        record(
            headers=[("@/home/u/.ssh/id_rsa", "x"), ("X-Ok", "1"), ("Bad Name", "v")]
        )
    )
    words = argv(cmd)
    assert "X-Ok: 1" in words
    assert not any(w.startswith("@") or w.startswith("Bad Name") for w in words)


def test_header_values_cannot_inject_lines() -> None:
    words = argv(curl_command(record(headers=[("X-A", "v\r\nX-Injected: 1")])))
    assert "X-A: v  X-Injected: 1" in words


def test_empty_header_value_uses_curl_semicolon_syntax() -> None:
    assert "X-Empty;" in argv(curl_command(record(headers=[("X-Empty", "")])))


def test_hop_by_hop_and_curl_managed_headers_are_skipped() -> None:
    hdrs = [
        ("Host", "h"),
        ("Content-Length", "3"),
        ("Accept-Encoding", "gzip"),
        ("X-K", "v"),
    ]
    words = argv(curl_command(record(headers=hdrs)))
    assert [w for w in words if ":" in w and not w.startswith("http")] == ["X-K: v"]


def test_non_url_first_word_is_passed_with_url_option() -> None:
    words = argv(curl_command(record(url="-o/tmp/pwned")))
    assert words[-2:] == ["--url", "-o/tmp/pwned"]


@pytest.mark.parametrize(
    ("url", "flag"),
    [
        ("https://api.example/files/../../etc/passwd", "--path-as-is"),
        ("https://api.example/a/./b", "--path-as-is"),
        ("https://api.example/r?t={{7*7}}", "--globoff"),
        ("https://api.example/q?filter[$ne]=1", "--globoff"),
    ],
)
def test_flags_keep_payload_urls_intact(url: str, flag: str) -> None:
    words = argv(curl_command(record(url=url)))
    assert flag in words
    assert url in words


def test_plain_url_gets_no_extra_flags() -> None:
    assert argv(curl_command(record())) == ["curl", "https://api.example/x"]


@pytest.mark.parametrize(
    ("method", "body", "expected"),
    [
        ("GET", "", []),
        ("POST", "x", []),
        ("GET", "x", ["-X", "GET"]),
        ("DELETE", "", ["-X", "DELETE"]),
        ("PATCH", "x", ["-X", "PATCH"]),
        ("HEAD", "", ["--head"]),
    ],
)
def test_method_flags(method: str, body: str, expected: list[str]) -> None:
    words = argv(curl_command(record(method, body=body)))
    assert words[1 : 1 + len(expected)] == expected
    if method == "HEAD":
        assert "--data-raw" not in words


def test_weird_method_is_quoted() -> None:
    words = argv(curl_command(record("GET;rm -rf ~")))
    assert words[1:3] == ["-X", "GET;RM -RF ~"]


# ------------------------------------------------------- credential masking


def test_bearer_token_is_replaced_by_placeholder() -> None:
    cmd = curl_command(record(headers=[("Authorization", f"Bearer {REAL_TOKEN}")]))
    assert REAL_TOKEN not in cmd
    assert "'Authorization: Bearer '\"$CHAOS_TOKEN\"" in cmd
    assert placeholders_in(cmd) == ["CHAOS_TOKEN"]


def test_basic_auth_and_api_keys_and_cookies() -> None:
    cmd = curl_command(
        record(
            url="https://user:pa55@api.example/x?api_key=SECRETKEY1&page=2&access_token=TOK9",
            headers=[
                ("Authorization", "Basic dXNlcjpwYXNz"),
                ("X-API-Key", "k-123456"),
                ("Cookie", f"session={REAL_SESSION}; theme=dark"),
                ("X-Trace", "abc"),
            ],
        )
    )
    for secret in (
        "dXNlcjpwYXNz",
        "k-123456",
        REAL_SESSION,
        "SECRETKEY1",
        "TOK9",
        "pa55",
    ):
        assert secret not in cmd
    assert placeholders_in(cmd) == [
        "CHAOS_USERINFO",
        "CHAOS_API_KEY",
        "CHAOS_TOKEN",
        "CHAOS_BASIC_AUTH",
        "CHAOS_COOKIE_SESSION",
    ]
    words = argv(cmd)
    assert "Cookie: session=$CHAOS_COOKIE_SESSION; theme=dark" in words
    assert "X-Trace: abc" in words
    assert "page=2" in words[words.index("curl") + 1]


def test_mcp_session_id_gets_its_own_placeholder() -> None:
    session = "example-mcp-session"
    cmd = curl_command(
        record(
            headers=[
                ("Content-Type", "application/json"),
                ("Mcp-Session-Id", session),
                ("MCP-Protocol-Version", "2025-06-18"),
            ],
        )
    )
    assert session not in cmd
    assert placeholders_in(cmd) == ["CHAOS_MCP_SESSION"]
    words = argv(cmd)
    assert "Mcp-Session-Id: $CHAOS_MCP_SESSION" in words
    assert "MCP-Protocol-Version: 2025-06-18" in words


def test_form_body_credentials_are_masked() -> None:
    cmd = curl_command(
        record(
            "POST",
            headers=[("Content-Type", "application/x-www-form-urlencoded")],
            body=f"user=bob&password={REAL_PASSWORD}&otp=123456",
        )
    )
    assert REAL_PASSWORD not in cmd and "123456" not in cmd
    assert argv(cmd)[-1] == "user=bob&password=$CHAOS_PASSWORD&otp=$CHAOS_OTP"


def test_nested_json_credentials_are_masked() -> None:
    body = json.dumps(
        {"auth": {"client_secret": "cs-999", "refresh_token": "rt-1"}, "x": [1]}
    )
    cmd = curl_command(
        record("POST", headers=[("Content-Type", "application/json")], body=body)
    )
    assert "cs-999" not in cmd and "rt-1" not in cmd
    assert set(placeholders_in(cmd)) == {"CHAOS_SECRET", "CHAOS_TOKEN"}


def test_non_credential_json_is_kept_byte_for_byte() -> None:
    body = '{"name":  "Mittens" ,"age":3}'
    cmd = curl_command(
        record("POST", headers=[("Content-Type", "application/json")], body=body)
    )
    assert argv(cmd)[-1] == body


def test_keep_preserves_payload_that_looks_like_a_credential() -> None:
    cmd = curl_command(
        record(headers=[("Authorization", f"Bearer {FORGED_JWT}")]), keep=[FORGED_JWT]
    )
    assert FORGED_JWT in cmd
    assert placeholders_in(cmd) == []


def test_trivial_keep_strings_are_ignored() -> None:
    cmd = curl_command(
        record(headers=[("Authorization", "Bearer abcdef")]), keep=["a", ""]
    )
    assert "abcdef" not in cmd


# --------------------------------------------------------------- sources


def test_exchange_prefers_recorded_request() -> None:
    ex = make_exchange("POST", "/api/v1/users", req_body='{"a": 1}')
    words = argv(curl_command(ex))
    assert "https://api.petshop.example/api/v1/users" in words
    assert "Authorization: Bearer $CHAOS_TOKEN" in words


def test_spec_only_uses_base_url_and_encodes_path_params() -> None:
    spec = RequestSpec(
        method="GET",
        path="/users/{id}/files",
        path_params={"id": "../etc passwd"},
        query=[("q", "a b&c")],
        identity=None,
    )
    words = argv(curl_command(spec, base_url="https://api.example/v1/"))
    assert words == [
        "curl",
        "https://api.example/v1/users/..%2Fetc%20passwd/files?q=a%20b%26c",
    ]


def test_spec_without_base_url_uses_target_placeholder() -> None:
    spec = RequestSpec(method="GET", path="/ping", identity=None)
    cmd = curl_command(spec)
    assert cmd == 'curl "$CHAOS_TARGET"/ping'


def test_spec_with_identity_adds_auth_placeholder() -> None:
    cmd = curl_command(
        RequestSpec(method="GET", path="/me"), base_url="https://a.example"
    )
    assert placeholders_in(cmd) == ["CHAOS_TOKEN"]
    assert "Bearer <credential>" not in cmd


@pytest.mark.parametrize(
    ("body", "ctype", "expected"),
    [
        (JsonBody(value={"a": [1, "ü"]}), "application/json", '{"a": [1, "ü"]}'),
        (
            FormBody(fields=[("a", "1 2"), ("b", "&")]),
            "application/x-www-form-urlencoded",
            "a=1+2&b=%26",
        ),
        (
            RawBody(content="<x/>", content_type="application/xml"),
            "application/xml",
            "<x/>",
        ),
        (
            GraphQLBody(query="{ me { id } }", variables={"v": 1}, operation_name="Me"),
            "application/json",
            '{"query": "{ me { id } }", "variables": {"v": 1}, "operationName": "Me"}',
        ),
    ],
)
def test_spec_bodies(body: object, ctype: str, expected: str) -> None:
    spec = RequestSpec(method="POST", path="/x", body=body, identity=None)  # type: ignore[arg-type]
    words = argv(curl_command(spec, base_url="https://a.example"))
    assert f"Content-Type: {ctype}" in words
    assert words[-2:] == ["--data-raw", expected]


def test_multipart_uses_form_string_and_safe_file_specs() -> None:
    spec = RequestSpec(
        method="POST",
        path="/upload",
        identity=None,
        body=MultipartBody(
            fields=[("note", "@/etc/passwd"), ("a=b", "<x")],
            files=[
                FilePart(
                    field="file",
                    filename='evil";type=text/html;x=".php',
                    content="<?php system($_GET[c]); ?>",
                    content_type="application/x-php",
                ),
                FilePart(
                    field="f2", filename="a.txt", content="x", content_type="bad type;x"
                ),
            ],
        ),
    )
    ex = Exchange(
        spec=spec,
        request=record(
            "POST",
            "https://a.example/upload",
            headers=[("Content-Type", "multipart/form-data; boundary=xyz")],
            body="--xyz...",
        ),
    )
    words = argv(curl_command(ex))
    assert ["--form-string", "note=@/etc/passwd"] == words[
        words.index("note=@/etc/passwd") - 1 :
    ][:2]
    assert "a_b=<x" in words
    assert (
        'file=@chaos-kitten-upload-1.bin;filename="evil\\";type=text/html;x=\\".php";type=application/x-php'
        in words
    )
    assert 'f2=@chaos-kitten-upload-2.bin;filename="a.txt"' in words
    assert not any(w.lower().startswith("content-type") for w in words)


def test_truncated_record_body_falls_back_to_spec_body() -> None:
    spec = RequestSpec(
        method="POST", path="/x", body=JsonBody(value={"k": "v"}), identity=None
    )
    rec = RequestRecord(
        method="POST", url="https://a.example/x", body='{"k": "v', body_truncated=True
    )
    assert argv(curl_command(Exchange(spec=spec, request=rec)))[-1] == '{"k": "v"}'


def test_unsupported_source_type() -> None:
    with pytest.raises(TypeError):
        curl_command("curl evil")  # type: ignore[arg-type]


def test_finding_poc_keeps_payload_and_falls_back_to_stored_poc() -> None:
    ex = make_exchange(
        "GET",
        "/me",
        identity=None,
        req_headers=[("Authorization", f"Bearer {FORGED_JWT}")],
    )
    f = Finding(
        rule_id="jwt.alg_none",
        title="t",
        category="c",
        severity=Severity.HIGH,
        payload=FORGED_JWT,
        evidence=Evidence(summary="s", exchanges=[ex]),
    )
    assert FORGED_JWT in (finding_poc(f) or "")
    bare = Finding(
        rule_id="r",
        title="t",
        category="c",
        severity=Severity.LOW,
        evidence=Evidence(summary="s"),
        poc="curl https://x.example",
    )
    assert finding_poc(bare) == "curl https://x.example"


def test_multiline_layout() -> None:
    cmd = curl_command(
        record("POST", headers=[("A", "1"), ("B", "2")], body="x"), multiline=True
    )
    lines = cmd.split(" \\\n  ")
    assert lines == [
        "curl https://api.example/x",
        "-H 'A: 1'",
        "-H 'B: 2'",
        "--data-raw x",
    ]
