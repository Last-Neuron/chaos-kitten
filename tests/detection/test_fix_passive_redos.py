"""Regression tests for super-linear regexes on target-controlled text (finding #20).

Every passive check and signature scanner owned by the passive group must
handle a hostile 2 MiB response (or header) in well under half a second.
Before the fix the Node.js / .NET stack-trace patterns and the ``Server``
banner regex were quadratic: a single response could stall a scan for hours.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import pytest

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import CheckContext
from chaos_kitten.detection.passive.banner import BannerCheck
from chaos_kitten.detection.passive.errors import VerboseErrorsCheck
from chaos_kitten.detection.passive.secrets import SecretsCheck
from chaos_kitten.detection.passive.sensitive import SensitiveDataCheck
from chaos_kitten.detection.signatures import (
    DOTNET_FRAME,
    NODE_FRAME,
    PHP_ERROR,
    SERVER_BANNER_RE,
    find_file_signatures,
    find_stack_traces,
)
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord
from chaos_kitten.models.surface import ApiSurface

SIZE = 2 * 1024 * 1024
LIMIT = 2.0  # seconds; real backtracking takes far longer, slow CI must not flake

#: Fragments that start (but never complete) the owned patterns.
SEEDS = [
    "\n",
    "a",
    "at a(",
    "    at f (",
    ":1:1)",
    "\\n    at ",
    " at A.B() in ",
    ":line 1",
    ".php on line",
    "Fatal error: ",
    'File "',
    "Traceback (most recent call last):\n",
    ".rb:1",
    "panic: x\n",
    "eyJ",
    "-eyJ",
    "eyJhbGciOi.",
    ".aws",
    "aws_secret=",
    "xoxb-",
    "ya29.",
    "-----BEGIN RSA ",
    '"private_key_id": "',
    "root:x:",
    "a/1",
    # Every literal prefix at once: all secret patterns run.
    'AKIA ghp_ xoxb- eyJ ya29. SG. SK AIza aws k_live_ PRIVATE KEY github_pat_ hooks.slack.com "private_key_id" ',
]


def _hostile(seed: str) -> str:
    return (seed * (SIZE // len(seed) + 1))[:SIZE]


def _ctx() -> CheckContext:
    async def never(spec: RequestSpec) -> Any:
        raise AssertionError("passive checks never send")

    config = ChaosKittenConfig.model_validate(
        {"target": {"base_url": "http://api.test"}}
    )
    return CheckContext(config=config, surface=ApiSurface(), send=never)


def _exchange(
    body: str = "",
    headers: list[tuple[str, str]] | None = None,
    ctype: str = "text/plain",
) -> Exchange:
    return Exchange(
        spec=RequestSpec(method="GET", path="/x"),
        response=ResponseRecord(
            status=500, body=body, headers=[("content-type", ctype), *(headers or [])]
        ),
    )


def _timed(fn: Callable[[], object]) -> float:
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


@pytest.mark.parametrize("seed", SEEDS, ids=repr)
def test_body_scanners_are_linear(seed: str) -> None:
    body = _hostile(seed)
    ctx = _ctx()
    exchange = _exchange(body)
    timings = {
        "VerboseErrorsCheck": _timed(
            lambda: VerboseErrorsCheck().inspect(exchange, ctx)
        ),
        "SecretsCheck": _timed(lambda: SecretsCheck().inspect(exchange, ctx)),
        "find_stack_traces": _timed(lambda: find_stack_traces(body)),
        "find_file_signatures": _timed(lambda: find_file_signatures(body)),
    }
    slow = {name: round(t, 3) for name, t in timings.items() if t >= LIMIT}
    assert not slow, f"super-linear on {seed!r}: {slow}"


@pytest.mark.parametrize(
    "pattern", [NODE_FRAME, DOTNET_FRAME, PHP_ERROR], ids=["node", "dotnet", "php"]
)
@pytest.mark.parametrize(
    "seed", [":1:1)", "at a(", ":line 1", ".php on line", "\n "], ids=repr
)
def test_anchored_frames_are_linear(pattern: Any, seed: str) -> None:
    body = _hostile(seed)
    assert _timed(lambda: list(pattern.finditer(body))) < LIMIT


@pytest.mark.parametrize("seed", ["a", "a/1", "a.", "a/1.", "-"], ids=repr)
def test_banner_is_linear(seed: str) -> None:
    value = _hostile(seed)
    exchange = _exchange(headers=[("server", value), ("x-powered-by", value)])
    assert _timed(lambda: BannerCheck().inspect(exchange, _ctx())) < LIMIT
    assert _timed(lambda: SERVER_BANNER_RE.search(value[: 64 * 1024])) < LIMIT


def test_sensitive_data_is_bounded_on_a_large_json_body() -> None:
    row = '{"name": "x", "password": "' + "*" * 30 + '", "notes": "' + "a" * 60 + '"},'
    body = "[" + (row * (SIZE // len(row)))[:-1] + "]"
    exchange = _exchange(body, ctype="application/json")
    exchange.response.status = 200  # type: ignore[union-attr]
    assert (
        _timed(lambda: SensitiveDataCheck().inspect(exchange, _ctx())) < LIMIT * 2
    )  # json.loads dominates


class TestSignaturesStillMatch:
    """The linear rewrites keep detecting the real artefacts."""

    def test_stack_traces(self) -> None:
        samples = {
            "Node.js": "TypeError: x is undefined\n    at Object.<anonymous> (/app/server.js:10:15)\n",
            ".NET": "   at Shop.Api.OrdersController.Get(Int32 id) in C:\\src\\Orders.cs:line 42\n",
            "PHP": "<b>Fatal error</b>: Uncaught Error in /var/www/index.php on line 7",
            "Python": 'Traceback (most recent call last):\n  File "/app/x.py", line 3, in <module>\n',
            "Java": "java.lang.NullPointerException\n\tat com.acme.Svc.run(Svc.java:12)\n",
        }
        for family, text in samples.items():
            assert family in {h.label for h in find_stack_traces(text)}, family

    def test_json_escaped_node_trace(self) -> None:
        text = '{"stack": "Error: boom\\n    at handler (/srv/app.js:3:9)\\n"}'
        assert "Node.js" in {h.label for h in find_stack_traces(text)}

    def test_banner(self) -> None:
        assert SERVER_BANNER_RE.search("Apache Tomcat/9.0.1") is not None
        assert SERVER_BANNER_RE.search("nginx") is None
