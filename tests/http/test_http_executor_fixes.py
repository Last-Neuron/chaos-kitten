"""Executor regressions: credentials per identity, cookies, throttling, bodies, bursts."""

from __future__ import annotations

import asyncio
import gzip
from collections.abc import AsyncIterator, Sequence

import httpx
import pytest

from chaos_kitten.http.auth import Credentials, split_token_scheme
from chaos_kitten.models.http import ErrorKind, RequestSpec

from .conftest import FakeClock, MockServer, executor_for, make_config

ALICE = "alice-session-not-real-01"
BOB = "bob-session-not-real-0002"
GATEWAY = "gateway-key-not-real-0003"


class Chunks(httpx.AsyncByteStream):
    def __init__(self, chunks: Sequence[bytes], fail: bool = False) -> None:
        self._chunks = list(chunks)
        self._fail = fail

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk
        if self._fail:
            raise httpx.RemoteProtocolError(
                "peer closed connection without sending complete message body"
            )


def get(path: str = "/me", **kw: object) -> RequestSpec:
    return RequestSpec(method="GET", path=path, **kw)  # type: ignore[arg-type]


# ------------------------------------------------- cookies & target headers


COOKIE_IDENTITIES = {
    "default": {"type": "cookie", "cookies": {"session": ALICE}},
    "user_b": {"type": "cookie", "cookies": {"session": BOB}},
}


async def test_cookie_precedence_and_payload_cookies() -> None:
    server = MockServer()
    config = make_config(
        target={"headers": {"Cookie": "lang=en; session=from-target"}},
        auth={"identities": COOKIE_IDENTITIES},
    )
    async with executor_for(server, config) as http:
        await http.send(get())
        assert server.last.cookies() == {"lang": "en", "session": ALICE}
        await http.send(get(cookies={"theme": "' OR '1'='1"}))
        assert server.last.cookies() == {
            "lang": "en",
            "session": ALICE,
            "theme": "' OR '1'='1",
        }
        await http.send(get(cookies={"session": "attacker-chosen"}))
        assert (
            server.last.cookies()["session"] == "attacker-chosen"
        )  # the test input wins
        await http.send(get(identity="user_b"))
        assert server.last.cookies() == {"session": BOB}  # no default-user cookies
        await http.send(get(identity=None))
        assert "cookie" not in server.last.headers
        await http.send(get(headers={"Cookie": "raw=1"}))
        assert server.last.cookies() == {"raw": "1"}  # an explicit header replaces all


async def test_target_cookie_kept_without_identities() -> None:
    server = MockServer()
    config = make_config(target={"headers": {"Cookie": "lang=en"}})
    async with executor_for(server, config) as http:
        exchange = await http.send(get(cookies={"q": "1"}))
    assert server.last.cookies() == {"lang": "en", "q": "1"}
    assert exchange.request is not None
    assert "lang=en" not in str(exchange.request.headers)  # masked in the record


async def test_target_authorization_only_for_default_identity() -> None:
    server = MockServer()
    config = make_config(
        target={
            "headers": {
                "Authorization": f"Bearer {ALICE}",
                "Ocp-Apim-Subscription-Key": GATEWAY,
                "Accept-Language": "en",
            }
        },
        auth={
            "identities": {
                "user_b": {"type": "bearer", "token": BOB},
                "user_c": {"type": "cookie", "cookies": {"sid": "carol-not-real"}},
            }
        },
    )
    seen: dict[str | None, httpx.Headers] = {}
    async with executor_for(server, config) as http:
        for identity in ("default", "user_b", "user_c", None):
            exchange = await http.send(get(identity=identity))
            assert exchange.error_kind == ErrorKind.NONE
            seen[identity] = server.last.headers
    assert seen["default"]["authorization"] == f"Bearer {ALICE}"
    assert seen["user_b"]["authorization"] == f"Bearer {BOB}"
    assert "authorization" not in seen["user_c"]  # never Alice's token
    for identity in ("default", "user_b", "user_c"):
        assert (
            seen[identity]["ocp-apim-subscription-key"] == GATEWAY
        )  # gateway key kept
    assert (
        "authorization" not in seen[None]
        and "ocp-apim-subscription-key" not in seen[None]
    )
    assert all(h["accept-language"] == "en" for h in seen.values())


# ------------------------------------------------------- Secure cookies


def login_server(set_cookie: str) -> MockServer:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, headers={"set-cookie": set_cookie}, json={})
        if "sid=" not in request.headers.get("cookie", ""):
            return httpx.Response(401, text="no session")
        return httpx.Response(200, text="welcome")

    return MockServer(handler)


@pytest.mark.parametrize(
    "base", ["http://127.0.0.1:8000", "http://localhost:3000", "http://api.test"]
)
async def test_secure_session_cookie_sent_back_over_plain_http(base: str) -> None:
    server = login_server("sid=s-not-real-1; Path=/; Secure; HttpOnly")
    config = make_config(
        target={"base_url": base},
        auth={
            "identities": {"default": {"type": "login", "login": {"path": "/login"}}}
        },
    )
    async with executor_for(server, config) as http:
        exchange = await http.send(get())
    assert exchange.response is not None and exchange.response.status == 200
    assert server.last.cookies() == {"sid": "s-not-real-1"}


def test_secure_cookie_not_downgraded_to_another_http_host() -> None:
    jar = httpx.Cookies()
    login = httpx.Response(
        200,
        headers={"set-cookie": "sid=s1; Domain=example.test; Path=/; Secure"},
        request=httpx.Request("POST", "http://a.example.test/login"),
    )
    jar.extract_cookies(login)
    creds = Credentials(jar=jar, jar_origin="http://a.example.test/login")
    assert creds.jar_cookies_for("http://a.example.test/me") == [("sid", "s1")]
    assert creds.jar_cookies_for("https://b.example.test/me") == [("sid", "s1")]
    assert creds.jar_cookies_for("http://b.example.test/me") == []
    https_origin = Credentials(jar=jar, jar_origin="https://a.example.test/login")
    assert https_origin.jar_cookies_for("http://a.example.test/me") == []


# ------------------------------------------------------ login token scheme


@pytest.mark.parametrize(
    ("prefix", "returned", "sent"),
    [
        ("Bearer ", "Bearer tok-not-real-1", "Bearer tok-not-real-1"),
        ("Bearer ", "tok-not-real-1", "Bearer tok-not-real-1"),
        ("", "Bearer tok-not-real-1", "Bearer tok-not-real-1"),
        ("", "tok-not-real-1", "tok-not-real-1"),
        ("JWT ", "jwt tok-not-real-1", "JWT tok-not-real-1"),
    ],
)
async def test_login_token_with_scheme(prefix: str, returned: str, sent: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(200, json={"token": returned})
        return httpx.Response(200, text="ok")

    server = MockServer(handler)
    login = {"path": "/login", "header_prefix": prefix}
    config = make_config(
        auth={"identities": {"default": {"type": "login", "login": login}}}
    )
    async with executor_for(server, config) as http:
        exchange = await http.send(get())
    assert exchange.error_kind == ErrorKind.NONE
    assert server.last.headers["authorization"] == sent


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Bearer abc", ("Bearer", "abc")),
        ("  token abc  ", ("token", "abc")),
        ("Basic abc", (None, "Basic abc")),  # not a token scheme
        ("Bearer a b", (None, "Bearer a b")),  # still rejected by validate_token
        ("abc", (None, "abc")),
        (42, (None, 42)),
    ],
)
def test_split_token_scheme(value: object, expected: tuple[object, object]) -> None:
    assert split_token_scheme(value) == expected


# ------------------------------------------------------------ throttling


def throttling_server(
    paths: dict[str, list[httpx.Response] | httpx.Response],
) -> MockServer:
    def handler(request: httpx.Request) -> httpx.Response:
        answer = paths.get(request.url.path)
        if isinstance(answer, list):
            return answer.pop(0) if answer else httpx.Response(200, text="ok")
        return answer if answer is not None else httpx.Response(200, text="ok")

    return MockServer(handler)


def r429(retry_after: str = "1") -> httpx.Response:
    return httpx.Response(429, headers={"retry-after": retry_after}, text="slow down")


async def test_locked_endpoint_does_not_stall_other_endpoints() -> None:
    clock = FakeClock()
    server = throttling_server({"/login": r429("3600")})
    async with executor_for(server, make_config(), clock=clock) as http:
        start = clock.now
        login = await http.send(RequestSpec(method="POST", path="/login"))
        assert login.error_kind == ErrorKind.RATE_LIMITED
        products = await http.send(get("/products"))
        assert products.error_kind == ErrorKind.NONE
        assert clock.now - start < 5  # nobody waited for the 120 s cap
        again = await http.send(RequestSpec(method="POST", path="/login"))
        assert again.error_kind == ErrorKind.RATE_LIMITED and "not sent" in (
            again.error or ""
        )
        assert [s.path for s in server.seen].count("/login") == 1
        clock.now += 121  # the hold expires
        await http.send(RequestSpec(method="POST", path="/login"))
        assert [s.path for s in server.seen].count("/login") == 2


async def test_endpoint_that_stays_throttled_is_held_back_alone() -> None:
    clock = FakeClock()
    server = throttling_server({"/login": r429("1")})
    async with executor_for(server, make_config(), clock=clock) as http:
        login = await http.send(RequestSpec(method="POST", path="/login"))
        assert login.error_kind == ErrorKind.RATE_LIMITED
        assert [s.path for s in server.seen] == ["/login"] * 3  # retried twice
        before = clock.now
        for _ in range(5):
            assert (
                await http.send(RequestSpec(method="POST", path="/login"))
            ).error_kind == (ErrorKind.RATE_LIMITED)
            assert (await http.send(get("/products"))).error_kind == ErrorKind.NONE
        assert clock.now - before < 2
        assert [s.path for s in server.seen].count("/login") == 3


async def test_short_host_pause_still_retries_and_recovers() -> None:
    clock = FakeClock()
    responses = [r429(), r429(), httpx.Response(200, text="a"), r429(), r429()]
    server = throttling_server({"/a": responses})
    async with executor_for(server, make_config(), clock=clock) as http:
        first = await http.send(get("/a"))
        second = await http.send(get("/a"))
    assert first.error_kind == ErrorKind.NONE and second.error_kind == ErrorKind.NONE
    assert len(server.seen) == 6
    assert clock.now >= 1000.0 + 4  # four honoured 1 s host pauses


# --------------------------------------------------------- broken bodies


async def test_body_cut_off_mid_way_is_kept_and_not_retried() -> None:
    server = MockServer(
        lambda r: httpx.Response(
            500,
            stream=Chunks(
                [b"<h1>Internal Server Error</h1>", b"<pre>Trace"], fail=True
            ),
        )
    )
    async with executor_for(server, make_config()) as http:
        exchange = await http.send(get("/crash"))
    assert exchange.error_kind == ErrorKind.PROTOCOL
    assert exchange.response is not None and exchange.response.status == 500
    assert exchange.response.body == "<h1>Internal Server Error</h1><pre>Trace"
    assert exchange.response.body_truncated
    assert len(server.seen) == 1


async def test_mislabelled_gzip_error_page_is_read_as_text() -> None:
    text = b"SQLSTATE[42000]: Syntax error or access violation"
    server = MockServer(
        lambda r: httpx.Response(
            500, headers={"content-encoding": "gzip"}, stream=Chunks([text])
        )
    )
    async with executor_for(server, make_config()) as http:
        exchange = await http.send(get("/search"))
    assert exchange.error_kind == ErrorKind.NONE
    assert exchange.response is not None and exchange.response.body == text.decode()


async def test_compression_bomb_capped_at_max_response_bytes() -> None:
    bomb = gzip.compress(gzip.compress(b"\0" * (32 << 20)))
    server = MockServer(
        lambda r: httpx.Response(
            200, headers={"content-encoding": "gzip, gzip"}, stream=Chunks([bomb])
        )
    )
    config = make_config(executor={"max_response_bytes": 4096})
    async with executor_for(server, config) as http:
        exchange = await http.send(get("/bomb"))
    assert exchange.response is not None
    assert exchange.response.body_truncated and len(exchange.response.body) == 4096


# ------------------------------------------------------------------ bursts


@pytest.mark.parametrize("concurrency", [1, 2])
async def test_multi_origin_burst_never_deadlocks(concurrency: int) -> None:
    server = MockServer()
    config = make_config(
        executor={"max_concurrency": concurrency, "per_host_concurrency": concurrency},
        safety={"allowed_domains": ["api.test", "other.test"]},
    )
    specs = [
        RequestSpec(method="POST", path="/redeem"),
        RequestSpec(method="POST", path="http://other.test/redeem"),
        RequestSpec(method="POST", path="/redeem"),
    ]
    async with executor_for(server, config) as http:
        results = await asyncio.wait_for(http.send_burst(specs), 5)
    assert [r.error_kind for r in results] == [ErrorKind.NONE] * 3
    assert sorted(s.url for s in server.seen) == [
        "http://api.test/redeem",
        "http://api.test/redeem",
        "http://other.test/redeem",
    ]
