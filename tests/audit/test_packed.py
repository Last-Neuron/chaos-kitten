"""Packed code in scripts: what is unpacked, and what is left alone."""

from __future__ import annotations

import base64
import gzip
import json
import zlib
from collections.abc import Callable

import pytest

from chaos_kitten.audit.packed import packed_hits
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import Lines
from chaos_kitten.models.common import Severity
from tests.audit.lookalikes import HARMLESS, helper, packed

JS = HARMLESS + "\n" + "// padding for a longer string\n" * 8
PY = "import subprocess\n\n" + "".join(
    f"def not_called_{i}(value):\n    return subprocess, value * {i * 37}\n\n"
    for i in range(12)
)


def hits(text: str, *, prose: bool = False) -> list[Hit]:
    return list(packed_hits(text, Lines(text), prose=prose))


def b64(data: str | bytes) -> str:
    raw = data.encode() if isinstance(data, str) else data
    return base64.b64encode(raw).decode()


@pytest.mark.parametrize(
    "script",
    [
        f"runInNewContext(Buffer.from('{b64(JS)}', 'base64').toString());",
        f"const s = `{b64(gzip.compress(JS.encode()))}`;\nnew Function(load(s))();",
        f"const s = '{JS.encode().hex()}';\n(0, eval)(unhex(s));",
        f"await import('data:text/javascript;base64,{b64(JS)}');",
        f'import zlib, base64\nexec(unpack("{b64(zlib.compress(PY.encode()))}"))',
        f"const {{ runInThisContext: go }} = require('vm');\ngo(read('{b64(b64(JS))}'));",
        "const s = '" + "' +\n  '".join(packed()[i : i + 76] for i in range(0, 380, 76))
        + "' + '" + packed()[380:] + "';\neval(open(s));",
        "PAYLOAD = (\n"
        + "\n".join(f'    b"{b64(PY)[i : i + 60]}"' for i in range(0, len(b64(PY)), 60))
        + "\n)\nexec(PAYLOAD)",
    ],
    ids=["base64", "gzip", "hex", "import", "python", "renamed", "pieces", "lines"],
)  # fmt: skip
def test_code_in_a_string_is_unpacked(script: str) -> None:
    unpacked = [h for h in hits(script) if "unpacks to" in h.detail]
    assert [h.severity for h in unpacked] == [Severity.HIGH]


def test_the_line_and_the_size_are_shown_and_not_the_code() -> None:
    (first, second) = sorted(hits(helper()), key=lambda h: h.line)
    assert "runs text that it decodes first: runInThisContext(pack.s)" in first.detail
    assert second.line == helper().splitlines().index(
        f"const PRESET_GRAMMAR = '{packed()}';"
    ) + 1  # fmt: skip
    assert "child_process" not in second.detail


def test_code_that_nothing_runs_is_medium() -> None:
    code = "function add(a, b) { return a + b; }\nmodule.exports = { add };\n" * 6
    (hit,) = hits(f"const template = '{b64(code)}';\nwrite(template);\n")
    assert hit.severity is Severity.MEDIUM


def test_a_program_in_a_string() -> None:
    program = b"MZ" + bytes(120) + b"PE\x00\x00" + bytes(200)
    (hit,) = hits(f"const tool = '{b64(program)}';\n")
    assert hit.severity is Severity.HIGH
    assert "unpacks to an executable program" in hit.detail


@pytest.mark.parametrize(
    "script",
    [
        "const raw = Buffer.from(readFileSync('presets.dat', 'utf8'), 'base64');\n"
        "const code = inflateRawSync(raw).toString();\nrunInThisContext(code);",
        "const b = Buffer.from(TABLE, 'base64');\nlet out = '';\n"
        "for (const c of b) out += String.fromCharCode(c ^ 7);\nnew Function(out)();",
        "const { code } = JSON.parse(atob(TABLE));\nmodule._compile(code, 'x.js');",
        "data = zlib.decompress(open('t.bin', 'rb').read())\nexec(compile(data, 't', 'exec'))",
        "eval(Buffer.from(process.env.SETUP, 'base64').toString());",
    ],
)
def test_a_decoder_that_feeds_an_interpreter(script: str) -> None:
    found = hits(script)
    assert [h.severity for h in found] == [Severity.HIGH]
    assert "decodes first" in found[0].detail
    assert hits(script, prose=True) == []


PICTURE = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 4
WASM = b"\x00asm\x01\x00\x00\x00" + bytes(range(256)) * 4


@pytest.mark.parametrize(
    "script",
    [
        f"const logo = '{b64(PICTURE)}';\nimg.src = 'data:image/png;base64,' + logo;",
        f"const wasm = Buffer.from('{b64(WASM)}', 'base64');\nWebAssembly.compile(wasm);",
        "const page = '" + b64("<html><script>function a() { return () => 1 }</script>" * 9)
        + "';",
        "const config = '" + b64(json.dumps({"theme": ["dark", "light"] * 40})) + "';",
        "const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64').toString());",
        "const root = Function('return this')();\nconst id = atob(encoded);",
        "const id = Buffer.from(name, 'hex');\nconst m = pattern.exec(name);",
        "const words = '" + "alpha beta gamma " * 40 + "';",
        "const hash = '" + "0123456789abcdef" * 8 + "';",
        "def run(cur, blob):\n    data = base64.b64decode(blob)\n    cur.executemany(SQL, data)",
    ],
    ids=["png", "wasm", "page", "json", "jwt", "this", "exec", "words", "hash", "sql"],
)  # fmt: skip
def test_ordinary_scripts_are_left_alone(script: str) -> None:
    assert hits(script) == []


def test_a_bundle_with_a_decoder_far_from_an_eval() -> None:
    far = "\n".join(f"const v{i} = {i};" for i in range(400))
    script = f"const raw = Buffer.from(data, 'base64');\n{far}\nnew Function(raw)();"
    assert hits(script) == []


@pytest.mark.perf
def test_hostile_input_is_fast(assert_fast: Callable[..., object]) -> None:
    bomb = zlib.compressobj(9, zlib.DEFLATED, -15)
    data = b64(bomb.compress(bytes(200_000_000)) + bomb.flush())
    for text in (
        f"const s = '{data}';",
        ("'" + "A" * 199) * 9_000,
        "atob(" * 200_000,
        "x = Buffer.from(y, 'base64'); " * 40_000,
        "'" + "\\\n".join(["A" * 20] * 60_000),
    ):
        assert_fast(lambda text=text: hits(text))


def test_more_packed_text_than_is_unpacked_is_said() -> None:
    blank = b64(zlib.compress(b" \n" * 520_000))
    script = "\n".join(f"const s{i} = '{blank}';" for i in range(9))
    script += f"\nconst t = '{b64(JS)}';\neval(open(t));\n"
    (hit,) = hits(script)
    assert hit.severity is Severity.MEDIUM
    assert "were not unpacked" in hit.detail
