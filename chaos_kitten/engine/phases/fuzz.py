"""Schema-aware negative fuzzing (``scan.fuzz``; ``scan.fuzz_level`` 1-5).

For every endpoint in scope whose benign baseline answered below 500, the
phase sends malformed but non-destructive values into each path / query /
form / JSON field (and GraphQL variable): type confusion, boundary and
overflowing numbers, very long strings, Unicode edge cases (bidi overrides,
zero-width and astral characters, a lone UTF-16 surrogate), NUL and control
characters, nulls, empty values, deep nesting, huge collections, values
outside an ``enum`` / ``minimum`` / ``maximum`` / ``maxLength`` / ``format``,
missing required fields, query-string array/object notation — plus a few
whole-body probes (malformed JSON, wrong ``Content-Type``, empty body, …).
``scan.fuzz_level`` controls how many values each field gets, how many
fields/probes per endpoint, and the size caps of long strings and deep or
large structures. Values are deterministic (no RNG): the same scan sends the
same requests.

JSON bodies are serialized here into a :class:`~chaos_kitten.models.http.RawBody`
so values a JSON library refuses (``NaN``, ``1e999``, 5000-digit integers, a
lone surrogate escape, 512 nested arrays) reach the server instead of
crashing the client.

Oracle (built to avoid false positives):

* ``fuzz.unhandled-error`` — a mutated request answers with an *unhandled*
  server error (5xx except the deliberate 501 / 503 / 505), the same input
  fails again when re-sent, and the endpoint's benign request still answers
  below 500 right afterwards (so the server is healthy and the input caused
  the error). Severity ``low``; ``medium`` when the error body leaks a stack
  trace or a database / driver error that the baseline does not contain.
  Confidence ``firm``. One finding per endpoint and field.
* ``fuzz.slow-response`` (``info``, ``tentative``) — an input that timed out
  twice in a row while the benign request stays responsive. Timeouts are
  never reported as vulnerabilities, and only a few are confirmed per scan
  (each confirmation can cost two full request timeouts).
* Client-side and transport problems (requests the HTTP stack refuses to
  build, scope / safety / budget refusals, connection errors) are never
  findings. If the target stops answering altogether the phase stops and
  leaves a warning.

Safety: endpoints whose baseline request is destructive (``DELETE``,
``…/delete``) are only fuzzed in ``safety.destructive_mode`` and, even then,
the path parameters of ``DELETE`` requests (the id of what gets deleted) are
never mutated. Outside destructive mode the phase never overwrites an object
the scan did not create: a ``PUT`` / ``PATCH`` endpoint is fuzzed on a
resource the phase creates first through its collection's ``POST`` (the
stateful phase's create step; its path parameters are then never mutated),
and is skipped with a coverage note when there is no such create step; a
GraphQL mutation that does more than create something is skipped as well.
Every request goes through
:meth:`~chaos_kitten.engine.context.EngineContext.send` (scope, budget,
audit, passive checks) with ``retry=False``.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.detection.base import effective_text, make_finding
from chaos_kitten.detection.signatures import (
    SignatureHit,
    find_nosql_errors,
    find_sql_errors,
    find_stack_traces,
)
from chaos_kitten.engine.context import EngineContext
from chaos_kitten.engine.phases.stateful import (
    CreatedResource,
    ResourceChain,
    build_chains,
    create_resource,
    find_chain,
)
from chaos_kitten.ingest.jsonpointer import (
    join_pointer,
    resolve_pointer,
    set_pointer,
    split_pointer,
)
from chaos_kitten.ingest.schemas import first_variant, required_names, schema_at
from chaos_kitten.models.attack import InjectionPoint
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import (
    ErrorKind,
    Exchange,
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestSpec,
)
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.surface import ApiSurface, Endpoint
from chaos_kitten.planning.requests import (
    build_baseline_request,
    inject,
    injection_points,
    writes_existing_object,
)

logger = logging.getLogger(__name__)

PHASE: Final = "fuzz"

#: Values tried per field, by fuzz level.
VALUES_PER_FIELD: Final[dict[int, int]] = {1: 4, 2: 6, 3: 10, 4: 16, 5: 40}
#: Fields fuzzed per endpoint, by fuzz level.
FIELDS_PER_ENDPOINT: Final[dict[int, int]] = {1: 8, 2: 16, 3: 32, 4: 64, 5: 128}
#: Whole-body probes per endpoint, by fuzz level.
BODY_PROBES: Final[dict[int, int]] = {1: 2, 2: 3, 3: 5, 4: 7, 5: 9}
#: Length of the "very long string" value in bodies, by fuzz level.
STRING_CAP: Final[dict[int, int]] = {1: 512, 2: 2048, 3: 8192, 4: 32768, 5: 65536}
#: Cap of long strings in URLs (path / query): servers refuse long lines early.
URL_STRING_CAP: Final = 4096
#: Depth of the "deeply nested" values, by fuzz level.
NESTING_DEPTH: Final[dict[int, int]] = {1: 32, 2: 64, 3: 128, 4: 256, 5: 512}
#: Elements of the "huge array" / keys of the "huge object", by fuzz level.
COLLECTION_SIZE: Final[dict[int, int]] = {1: 100, 2: 500, 3: 1000, 4: 5000, 5: 10000}
#: Digits of the "huge integer literal" (above Python's 4300-digit parse limit).
HUGE_INT_DIGITS: Final = 5000
#: Statuses that are deliberate answers, not crashes.
NOT_UNHANDLED: Final = frozenset({501, 503, 505})
#: Slow-response confirmations per scan (each may cost two full timeouts).
MAX_TIMEOUT_CHECKS: Final = 3
#: Transport failures: no HTTP answer at all. Never reported as findings.
TRANSPORT_ERRORS: Final = frozenset(
    {ErrorKind.CONNECT, ErrorKind.TIMEOUT, ErrorKind.PROTOCOL, ErrorKind.TLS}
)
#: Nested containers (objects/arrays inside the body) fuzzed as a whole.
MAX_CONTAINERS: Final = 16
#: Characters of a payload shown in a finding.
PAYLOAD_PREVIEW: Final = 120
#: Coverage notes kept per endpoint.
MAX_NOTES: Final = 20

#: Placeholder swapped for a literal JSON fragment after serialization.
_SLOT: Final = "ck-fuzz-slot-5f0c2b7e9d"
_TEXT_LOCATIONS: Final = frozenset({ParamLocation.PATH, ParamLocation.QUERY})

QueryShape = Literal["repeat", "array", "object"]

DEFAULT_REMEDIATION: Final = (
    "Validate and coerce every input against a strict schema at the API boundary "
    "and answer malformed input with a 4xx error. Catch unexpected exceptions in "
    "a global error handler that logs the details server-side and returns a "
    "generic error body; never return stack traces or database errors to clients."
)
DEFAULT_REFERENCES: Final = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/20.html",
)


# --------------------------------------------------------------------------- values


@dataclass(frozen=True)
class FuzzLimits:
    """Size and count caps derived from ``scan.fuzz_level``."""

    level: int
    values: int
    fields: int
    body_probes: int
    string: int
    depth: int
    items: int

    @classmethod
    def for_level(cls, level: int) -> FuzzLimits:
        lvl = min(5, max(1, int(level)))
        return cls(
            level=lvl,
            values=VALUES_PER_FIELD[lvl],
            fields=FIELDS_PER_ENDPOINT[lvl],
            body_probes=BODY_PROBES[lvl],
            string=STRING_CAP[lvl],
            depth=NESTING_DEPTH[lvl],
            items=COLLECTION_SIZE[lvl],
        )


@dataclass(frozen=True)
class FuzzValue:
    """One malformed input.

    Attributes:
        label: human description (``"integer above int64 (2^63)"``).
        kind: family (type, boundary, length, unicode, encoding, null, empty,
            depth, format, missing, structure, body).
        json: literal JSON text placed at a JSON field (``None``: not for JSON).
        text: value for path / query / form fields (``None``: not applicable).
        remove: drop the field instead of setting a value.
        shape: query-string structure trick (``name[]=``, ``name[k]=``, repeat).
        body: a whole replacement body (body-level probes).
        content_type: replaces the request's ``Content-Type`` (body probes).
    """

    label: str
    kind: str
    json: str | None = None
    text: str | None = None
    remove: bool = False
    shape: QueryShape | None = None
    body: RawBody | None = None
    content_type: str | None = None

    @property
    def dedup_key(self) -> tuple[Any, ...]:
        body = self.body.content if self.body is not None else None
        return (self.json, self.text, self.remove, self.shape, body, self.content_type)

    def preview(self, json_location: bool) -> str:
        """ASCII-safe rendering of what is sent, for findings and logs."""
        if self.remove:
            return f"{self.label} (field omitted)"
        if self.shape is not None:
            return self.label
        if self.body is not None:
            raw = self.body.content
        else:
            raw = (self.json if json_location else self.text) or ""
        return f"{self.label}: {_ascii_preview(raw)}"


def _ascii_preview(raw: str) -> str:
    """Printable-ASCII preview (control characters and non-ASCII escaped)."""
    shown = raw[:PAYLOAD_PREVIEW]
    text = shown.encode("ascii", "backslashreplace").decode("ascii")
    text = "".join(c if 32 <= ord(c) < 127 else f"\\x{ord(c):02x}" for c in text)
    if len(raw) > PAYLOAD_PREVIEW:
        text += f"… ({len(raw)} chars)"
    return text


def dump_json(value: Any) -> str:
    """Serialize like a lenient client: ``NaN``/``Infinity`` allowed, UTF-8 kept.

    Falls back to ASCII escapes when the text holds lone surrogates, so the
    result is always encodable (and storable in a report).
    """
    text = json.dumps(value, ensure_ascii=False, allow_nan=True, separators=(",", ":"))
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = json.dumps(
            value, ensure_ascii=True, allow_nan=True, separators=(",", ":")
        )
    return text


def nested_array(depth: int) -> str:
    """``[[[…]]]`` nested ``depth`` levels deep (built as text: no recursion)."""
    return "[" * depth + "]" * depth


def nested_object(depth: int) -> str:
    """``{"ck":{"ck":…{}}}`` nested ``depth`` levels deep."""
    return '{"ck":' * depth + "{}" + "}" * depth


_NULL = FuzzValue("null", "null", json="null")
_MISSING = FuzzValue("missing required field", "missing", remove=True)
_SHAPES: Final = (
    FuzzValue(
        "query parameter in array notation (name[]=…)", "structure", shape="array"
    ),
    FuzzValue(
        "query parameter in object notation (name[key]=…)", "structure", shape="object"
    ),
    FuzzValue("repeated query parameter", "structure", shape="repeat"),
)


def _chars(*codepoints: int) -> str:
    """Build a string from code points (keeps invisible characters out of the source)."""
    return "".join(chr(c) for c in codepoints)


_BIDI: Final = (
    "ck" + _chars(0x202E) + "gnp.exe" + _chars(0x200B, 0x200C, 0x200D, 0xFEFF)
)
_CONTROL: Final = "".join(chr(c) for c in range(1, 32)) + "\x7f"
_FORMAT: Final = "%s%s%s%n%x%d%p"
_COMBINING: Final = (
    "k"
    + _chars(0x336, 0x327, 0x34E, 0x353)
    + "i"
    + _chars(0x335, 0x321)
    + "t"
    + _chars(0x334, 0x322)
) * 8
_NONCHARS: Final = _chars(0xFFFE, 0xFFFF, 0xFFFD, 0x10FFFF)
_ARABIC_DIGITS: Final = _chars(0x661, 0x662, 0x663)


def _emoji(limits: FuzzLimits) -> str:
    count = max(8, min(256, limits.string // 64))
    family = _chars(0x1F468, 0x200D, 0x1F469, 0x200D, 0x1F467, 0x200D, 0x1F466)
    return "\U0001f431" * count + family


def _string_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    cap = min(limits.string, URL_STRING_CAP) if url else limits.string
    long = "A" * cap
    emoji = _emoji(limits)
    return [
        FuzzValue("integer instead of string", "type", json="1337"),
        _NULL,
        FuzzValue(
            f"very long string ({cap} characters)",
            "length",
            json=dump_json(long),
            text=long,
        ),
        FuzzValue("empty string", "empty", json='""', text=""),
        FuzzValue("array instead of string", "type", json='["ck"]'),
        FuzzValue(
            "Unicode bidi override and zero-width characters",
            "unicode",
            json=dump_json(_BIDI),
            text=_BIDI,
        ),
        FuzzValue("NUL byte", "encoding", json=dump_json("ck\x00ck"), text="ck\x00ck"),
        FuzzValue("lone UTF-16 surrogate", "encoding", json='"\\ud800ck"'),
        FuzzValue("object instead of string", "type", json='{"ck":"ck"}'),
        FuzzValue(
            "emoji and astral-plane characters",
            "unicode",
            json=dump_json(emoji),
            text=emoji,
        ),
        FuzzValue(
            "ASCII control characters",
            "encoding",
            json=dump_json(_CONTROL),
            text=_CONTROL,
        ),
        FuzzValue(
            "format-string specifiers",
            "encoding",
            json=dump_json(_FORMAT),
            text=_FORMAT,
        ),
        FuzzValue("boolean instead of string", "type", json="false"),
        FuzzValue(
            "combining characters",
            "unicode",
            json=dump_json(_COMBINING),
            text=_COMBINING,
        ),
        FuzzValue(
            "whitespace only", "empty", json=dump_json(" \t\r\n "), text=" \t\r\n "
        ),
        FuzzValue(
            "Unicode noncharacters",
            "unicode",
            json=dump_json(_NONCHARS),
            text=_NONCHARS,
        ),
        FuzzValue("deeply nested array", "depth", json=nested_array(limits.depth)),
    ]


def _integer_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    huge = "9" * HUGE_INT_DIGITS
    return [
        FuzzValue(
            "string instead of integer",
            "type",
            json='"ck-not-a-number"',
            text="ck-not-a-number",
        ),
        _NULL,
        FuzzValue(
            "integer above int64 (2^63)", "boundary", json=str(2**63), text=str(2**63)
        ),
        FuzzValue("negative integer", "boundary", json="-1", text="-1"),
        FuzzValue("float instead of integer", "type", json="1.5", text="1.5"),
        FuzzValue("array instead of integer", "type", json="[1]"),
        FuzzValue(
            "number overflowing a double (1e999)",
            "boundary",
            json="1e999",
            text="1e999",
        ),
        FuzzValue("NaN", "boundary", json="NaN", text="NaN"),
        FuzzValue("object instead of integer", "type", json='{"ck":1}'),
        FuzzValue(
            "integer below int64 (-2^63-1)",
            "boundary",
            json=str(-(2**63) - 1),
            text=str(-(2**63) - 1),
        ),
        FuzzValue(
            "integer above int32 (2^31)", "boundary", json=str(2**31), text=str(2**31)
        ),
        FuzzValue("zero", "boundary", json="0", text="0"),
        FuzzValue("empty string", "empty", json='""', text=""),
        FuzzValue("boolean instead of integer", "type", json="true", text="true"),
        FuzzValue("Infinity", "boundary", json="Infinity", text="Infinity"),
        FuzzValue(
            f"integer literal with {HUGE_INT_DIGITS} digits",
            "length",
            json=huge,
            text=None if url else huge,
        ),
        FuzzValue("hexadecimal notation", "encoding", json='"0x1F"', text="0x1F"),
        FuzzValue(
            "non-ASCII digits",
            "unicode",
            json=dump_json(_ARABIC_DIGITS),
            text=_ARABIC_DIGITS,
        ),
        FuzzValue("negative zero", "boundary", json="-0", text="-0"),
        FuzzValue(
            "number padded with whitespace", "encoding", json='" 1 "', text=" 1 "
        ),
        FuzzValue("deeply nested array", "depth", json=nested_array(limits.depth)),
    ]


def _number_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    return [
        FuzzValue(
            "string instead of number",
            "type",
            json='"ck-not-a-number"',
            text="ck-not-a-number",
        ),
        _NULL,
        FuzzValue("NaN", "boundary", json="NaN", text="NaN"),
        FuzzValue(
            "number overflowing a double (1e999)",
            "boundary",
            json="1e999",
            text="1e999",
        ),
        FuzzValue("negative number", "boundary", json="-1.5", text="-1.5"),
        FuzzValue("array instead of number", "type", json="[1.5]"),
        FuzzValue("Infinity", "boundary", json="Infinity", text="Infinity"),
        FuzzValue("-Infinity", "boundary", json="-Infinity", text="-Infinity"),
        FuzzValue(
            "number underflowing a double (1e-400)",
            "boundary",
            json="1e-400",
            text="1e-400",
        ),
        FuzzValue("object instead of number", "type", json='{"ck":1}'),
        FuzzValue("decimal comma", "encoding", json='"1,5"', text="1,5"),
        FuzzValue("empty string", "empty", json='""', text=""),
        FuzzValue("boolean instead of number", "type", json="true", text="true"),
        FuzzValue("negative zero", "boundary", json="-0.0", text="-0.0"),
        FuzzValue(
            "integer above int64 (2^63)", "boundary", json=str(2**63), text=str(2**63)
        ),
        FuzzValue("deeply nested array", "depth", json=nested_array(limits.depth)),
    ]


def _boolean_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    return [
        FuzzValue("string instead of boolean", "type", json='"true"', text="ck-maybe"),
        _NULL,
        FuzzValue("integer instead of boolean", "type", json="2", text="2"),
        FuzzValue("empty string", "empty", json='""', text=""),
        FuzzValue("array instead of boolean", "type", json="[true]"),
        FuzzValue("object instead of boolean", "type", json='{"ck":true}'),
        FuzzValue("negative integer", "boundary", json="-1", text="-1"),
        FuzzValue("capitalised literal", "encoding", json='"TRUE"', text="TRUE"),
        FuzzValue("deeply nested array", "depth", json=nested_array(limits.depth)),
    ]


def _array_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    size = limits.items
    return [
        FuzzValue("object instead of array", "type", json='{"ck":1}'),
        _NULL,
        FuzzValue("string instead of array", "type", json='"ck"', text="ck"),
        FuzzValue("array containing null", "null", json="[null]"),
        FuzzValue(
            f"huge array ({size} elements)",
            "length",
            json="[" + ",".join(["1"] * size) + "]",
        ),
        FuzzValue("deeply nested array", "depth", json=nested_array(limits.depth)),
        FuzzValue("mixed-type array", "type", json='[1,"ck",null,true,{},[]]'),
        FuzzValue("empty array", "empty", json="[]", text=""),
        FuzzValue("separators only", "encoding", text=",,,,"),
        FuzzValue("integer instead of array", "type", json="1"),
    ]


def _object_values(limits: FuzzLimits, url: bool) -> list[FuzzValue]:
    size = limits.items
    many = "{" + ",".join(f'"ck{i}":{i}' for i in range(size)) + "}"
    return [
        FuzzValue("array instead of object", "type", json="[]"),
        _NULL,
        FuzzValue("string instead of object", "type", json='"ck"', text="ck"),
        FuzzValue("deeply nested object", "depth", json=nested_object(limits.depth)),
        FuzzValue(f"object with {size} keys", "length", json=many),
        FuzzValue("integer instead of object", "type", json="1"),
        FuzzValue("empty object", "empty", json="{}"),
        FuzzValue("empty key", "encoding", json='{"":""}'),
        FuzzValue("boolean instead of object", "type", json="true"),
    ]


_TABLES: Final = {
    "string": _string_values,
    "integer": _integer_values,
    "number": _number_values,
    "boolean": _boolean_values,
    "array": _array_values,
    "object": _object_values,
}


def _number(value: Any) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def _bound_text(value: float | int, integer: bool) -> str:
    if integer:
        return str(int(value))
    return dump_json(value)


def _schema_values(
    json_type: str, schema: dict[str, Any], limits: FuzzLimits, url: bool
) -> list[FuzzValue]:
    """Values derived from the declared constraints (tried first)."""
    out: list[FuzzValue] = []
    integer = json_type == "integer"
    enum = schema.get("enum")
    if isinstance(enum, list) and enum:
        if json_type in ("integer", "number"):
            nums = [n for n in (_number(v) for v in enum) if n is not None]
            bad = (max(nums) + 1) if nums else 987654321
            text = _bound_text(bad, integer)
            out.append(
                FuzzValue("value outside the enum", "boundary", json=text, text=text)
            )
        else:
            out.append(
                FuzzValue(
                    "value outside the enum",
                    "boundary",
                    json='"ck-not-in-enum"',
                    text="ck-not-in-enum",
                )
            )
    if json_type in ("integer", "number"):
        minimum = _number(schema.get("minimum"))
        maximum = _number(schema.get("maximum"))
        ex_min = _number(schema.get("exclusiveMinimum"))  # OAS 3.1 numeric form
        ex_max = _number(schema.get("exclusiveMaximum"))
        if schema.get("exclusiveMinimum") is True and minimum is not None:
            ex_min = minimum
        if schema.get("exclusiveMaximum") is True and maximum is not None:
            ex_max = maximum
        if ex_min is not None:
            text = _bound_text(ex_min, integer)
            out.append(
                FuzzValue(
                    "value at the exclusive minimum", "boundary", json=text, text=text
                )
            )
        elif minimum is not None:
            text = _bound_text(minimum - 1, integer)
            out.append(
                FuzzValue("value below the minimum", "boundary", json=text, text=text)
            )
        if ex_max is not None:
            text = _bound_text(ex_max, integer)
            out.append(
                FuzzValue(
                    "value at the exclusive maximum", "boundary", json=text, text=text
                )
            )
        elif maximum is not None:
            text = _bound_text(maximum + 1, integer)
            out.append(
                FuzzValue("value above the maximum", "boundary", json=text, text=text)
            )
    if json_type == "string":
        cap = min(limits.string, URL_STRING_CAP) if url else limits.string
        max_len = schema.get("maxLength")
        if (
            isinstance(max_len, int)
            and not isinstance(max_len, bool)
            and 0 <= max_len < cap
        ):
            text = "A" * (max_len + 1)
            out.append(
                FuzzValue(
                    "string longer than maxLength",
                    "length",
                    json=dump_json(text),
                    text=text,
                )
            )
        min_len = schema.get("minLength")
        if isinstance(min_len, int) and not isinstance(min_len, bool) and min_len > 1:
            text = "A" * (min_len - 1)
            out.append(
                FuzzValue(
                    "string shorter than minLength",
                    "length",
                    json=dump_json(text),
                    text=text,
                )
            )
        out.extend(_format_values(schema.get("format")))
    return out


_FORMAT_VALUES: Final[dict[str, tuple[tuple[str, str], ...]]] = {
    "email": (("malformed e-mail address", "ck@@kitten@"),),
    "uuid": (("malformed UUID", "00000000-0000-0000-0000-00000000000g"),),
    "date-time": (("impossible date-time", "2026-13-45T25:61:61Z"),),
    "date": (("impossible date", "2026-02-31"),),
    "time": (("impossible time", "25:61:61"),),
    "uri": (("malformed URI", "http://[::1"),),
    "url": (("malformed URI", "http://[::1"),),
    "ipv4": (("malformed IPv4 address", "999.999.999.999"),),
    "ipv6": (("malformed IPv6 address", "::ffff::1::"),),
    "hostname": (("malformed hostname", "-ck..kitten-"),),
    "byte": (("invalid base64", "!!!not-base64!!!"),),
}


def _format_values(fmt: Any) -> list[FuzzValue]:
    if not isinstance(fmt, str):
        return []
    return [
        FuzzValue(label, "format", json=dump_json(text), text=text)
        for label, text in _FORMAT_VALUES.get(fmt.lower(), ())
    ]


def fuzz_values(
    json_type: str,
    schema: dict[str, Any] | None,
    *,
    location: ParamLocation,
    json_location: bool,
    required: bool,
    limits: FuzzLimits,
) -> list[FuzzValue]:
    """The malformed values for one field, most bug-revealing first, capped by level.

    ``json_location`` is true for JSON body fields and GraphQL variables (any
    JSON value can be sent); otherwise only text values apply. ``required``
    adds a "missing required field" probe (never for path parameters).
    """
    schema = schema if isinstance(schema, dict) else {}
    typ = json_type if json_type in _TABLES else "string"
    url = location in _TEXT_LOCATIONS
    values = _schema_values(typ, schema, limits, url) + _TABLES[typ](limits, url)
    if required and location != ParamLocation.PATH:
        values.insert(min(2, len(values)), _MISSING)
    if location == ParamLocation.QUERY:
        values[1:1] = list(_SHAPES[:2])
        values.append(_SHAPES[2])
    out: list[FuzzValue] = []
    seen: set[tuple[Any, ...]] = set()
    for value in values:
        if not _applies(value, location, json_location):
            continue
        if value.dedup_key in seen:
            continue
        seen.add(value.dedup_key)
        out.append(value)
        if len(out) >= limits.values:
            break
    return out


def _applies(value: FuzzValue, location: ParamLocation, json_location: bool) -> bool:
    if value.body is not None:
        return False
    if value.remove:
        return location != ParamLocation.PATH
    if value.shape is not None:
        return location == ParamLocation.QUERY
    if json_location:
        return value.json is not None
    if value.text is None:
        return False
    if location == ParamLocation.PATH:
        # Values that would change the route (empty segment, dot segments, an
        # extra slash) would blame the wrong endpoint for an error.
        return (
            value.text not in ("", ".", "..")
            and "/" not in value.text
            and value.text.strip() != ""
        )
    return True


# --------------------------------------------------------------------------- requests


def _header(headers: dict[str, str], name: str) -> str | None:
    lname = name.lower()
    return next((v for k, v in headers.items() if k.lower() == lname), None)


def _without_header(headers: dict[str, str], name: str) -> dict[str, str]:
    lname = name.lower()
    return {k: v for k, v in headers.items() if k.lower() != lname}


def _json_document(body: JsonBody | GraphQLBody) -> tuple[Any, list[str]]:
    """The JSON document of ``body`` and the pointer prefix of its fields."""
    if isinstance(body, GraphQLBody):
        doc: dict[str, Any] = {
            "query": body.query,
            "variables": copy.deepcopy(body.variables or {}),
        }
        if body.operation_name:
            doc["operationName"] = body.operation_name
        return doc, ["variables"]
    return copy.deepcopy(body.value), []


def _remove_at(doc: Any, tokens: list[str]) -> bool:
    if not tokens:
        return False
    try:
        parent = resolve_pointer(doc, tokens[:-1])
    except KeyError:
        return False
    last = tokens[-1]
    if isinstance(parent, dict) and last in parent:
        del parent[last]
        return True
    if isinstance(parent, list) and last.isdigit() and int(last) < len(parent):
        del parent[int(last)]
        return True
    return False


def json_with(
    body: JsonBody | GraphQLBody, pointer: str, value: FuzzValue
) -> str | None:
    """Serialize ``body`` with ``value`` placed at (or removed from) ``pointer``.

    Returns ``None`` when the pointer does not exist in this body.
    """
    doc, prefix = _json_document(body)
    try:
        tokens = prefix + split_pointer(pointer)
        if value.remove:
            if not _remove_at(doc, tokens):
                return None
            return dump_json(doc)
        if value.json is None:
            return None
        doc = set_pointer(doc, tokens, _SLOT)
        text = dump_json(doc)
    except (KeyError, TypeError, ValueError, RecursionError):
        return None
    slot = json.dumps(_SLOT)
    if slot not in text:
        return None
    return text.replace(slot, value.json, 1)


def _query_shape(spec: RequestSpec, name: str, shape: QueryShape) -> RequestSpec:
    new = spec.model_copy(deep=True)
    current = next((v for k, v in new.query if k == name), "ck")
    rest = [(k, v) for k, v in new.query if k != name]
    if shape == "array":
        rest.append((f"{name}[]", current))
    elif shape == "object":
        rest.append((f"{name}[ck]", current))
    else:
        rest.extend([(name, current), (name, "ck-second")])
    new.query = rest
    return new


def _without_field(spec: RequestSpec, point: InjectionPoint) -> RequestSpec | None:
    new = spec.model_copy(deep=True)
    if point.location == ParamLocation.QUERY:
        if not any(k == point.name for k, _ in new.query):
            return None
        new.query = [(k, v) for k, v in new.query if k != point.name]
        return new
    body = new.body
    if isinstance(body, (FormBody, MultipartBody)):
        if not any(k == point.name for k, _ in body.fields):
            return None
        body.fields = [(k, v) for k, v in body.fields if k != point.name]
        return new
    return None


def is_json_location(spec: RequestSpec, point: InjectionPoint) -> bool:
    """Whether ``point`` is a field of a JSON body or GraphQL variables."""
    return point.location == ParamLocation.BODY and isinstance(
        spec.body, (JsonBody, GraphQLBody)
    )


def build_request(
    base: RequestSpec, point: InjectionPoint, value: FuzzValue
) -> RequestSpec | None:
    """The fuzz request for ``value`` at ``point`` (``None`` when it does not apply)."""
    spec: RequestSpec | None
    if value.body is not None:
        headers = _without_header(base.headers, "content-type")
        spec = base.model_copy(update={"body": value.body, "headers": headers})
    elif is_json_location(base, point):
        body = base.body
        assert isinstance(body, (JsonBody, GraphQLBody))
        content = json_with(body, point.name, value)
        if content is None:
            return None
        content_type = _header(base.headers, "content-type") or "application/json"
        spec = base.model_copy(
            update={"body": RawBody(content=content, content_type=content_type)}
        )
    elif value.remove:
        spec = _without_field(base, point)
    elif value.shape is not None:
        if point.location != ParamLocation.QUERY:
            return None
        spec = _query_shape(base, point.name, value.shape)
    else:
        if value.text is None:
            return None
        try:
            spec = inject(base, point, value.text)
        except ValueError:
            return None
    if spec is None:
        return None
    tags = {**spec.tags, "phase": PHASE, "fuzz": value.label}
    return spec.model_copy(update={"tags": tags, "retry": False})


def body_probes(base: RequestSpec, limits: FuzzLimits) -> list[FuzzValue]:
    """Whole-body probes (malformed document, wrong content type …) for ``base``."""
    body = base.body
    probes: list[FuzzValue] = []
    if isinstance(body, JsonBody):
        content_type = _header(base.headers, "content-type") or "application/json"
        try:
            document = dump_json(body.value)
        except (TypeError, ValueError, RecursionError):
            return []
        truncated = document[: max(1, len(document) // 2)] if len(document) > 1 else "{"
        probes = [
            FuzzValue(
                "malformed JSON (truncated document)",
                "body",
                body=RawBody(content=truncated, content_type=content_type),
            ),
            FuzzValue(
                "JSON sent as text/plain",
                "body",
                body=RawBody(content=document, content_type="text/plain"),
            ),
            FuzzValue(
                "empty body with a JSON Content-Type",
                "body",
                body=RawBody(content="", content_type=content_type),
            ),
            FuzzValue(
                "JSON array instead of object"
                if isinstance(body.value, dict)
                else "JSON object instead of the expected document",
                "body",
                body=RawBody(
                    content="[]" if isinstance(body.value, dict) else "{}",
                    content_type=content_type,
                ),
            ),
            FuzzValue(
                "JSON sent as application/xml",
                "body",
                body=RawBody(content=document, content_type="application/xml"),
            ),
            FuzzValue(
                "JSON null document",
                "body",
                body=RawBody(content="null", content_type=content_type),
            ),
            FuzzValue(
                "deeply nested JSON document",
                "body",
                body=RawBody(
                    content=nested_array(limits.depth), content_type=content_type
                ),
            ),
            FuzzValue(
                "form-encoded body instead of JSON",
                "body",
                body=RawBody(
                    content="ck=1&ck=2",
                    content_type="application/x-www-form-urlencoded",
                ),
            ),
            FuzzValue(
                "JSON with trailing garbage",
                "body",
                body=RawBody(content=document + "}]ck", content_type=content_type),
            ),
        ]
    elif isinstance(body, (FormBody, MultipartBody)):
        declared = (
            "multipart/form-data"
            if isinstance(body, MultipartBody)
            else "application/x-www-form-urlencoded"
        )
        probes = [
            FuzzValue(
                "JSON document instead of a form",
                "body",
                body=RawBody(content='{"ck":1}', content_type="application/json"),
            ),
            FuzzValue(
                "empty form body",
                "body",
                body=RawBody(content="", content_type=declared),
            ),
        ]
        if isinstance(body, MultipartBody):
            probes.append(
                FuzzValue(
                    "multipart body without a boundary",
                    "body",
                    body=RawBody(
                        content="--ck\r\nck\r\n", content_type="multipart/form-data"
                    ),
                )
            )
    elif isinstance(body, RawBody) and body.content:
        half = body.content[: max(1, len(body.content) // 2)]
        probes = [
            FuzzValue(
                "truncated document",
                "body",
                body=RawBody(content=half, content_type=body.content_type),
            ),
            FuzzValue(
                "empty body",
                "body",
                body=RawBody(content="", content_type=body.content_type),
            ),
        ]
    return probes[: limits.body_probes]


# --------------------------------------------------------------------------- fields


BODY_POINT: Final = InjectionPoint(
    location=ParamLocation.BODY, name="", json_type="object"
)


@dataclass(frozen=True)
class FuzzField:
    """One field to fuzz and what the spec says about it."""

    point: InjectionPoint
    schema: dict[str, Any]
    required: bool


def _as_schema(value: Any) -> dict[str, Any]:
    variant = first_variant(value)
    return variant if isinstance(variant, dict) else {}


def _field_info(
    endpoint: Endpoint, base: RequestSpec, point: InjectionPoint
) -> tuple[dict[str, Any], bool]:
    if point.location in _TEXT_LOCATIONS:
        param = next(
            (p for p in endpoint.params_in(point.location) if p.name == point.name),
            None,
        )
        if param is None:
            return {}, point.location == ParamLocation.PATH
        return _as_schema(
            param.json_schema
        ), param.required or point.location == ParamLocation.PATH
    body = base.body
    if isinstance(body, GraphQLBody):
        root: Any = (
            endpoint.graphql.variables_schema if endpoint.graphql is not None else {}
        )
    else:
        root = (
            endpoint.request_body.json_schema
            if endpoint.request_body is not None
            else {}
        )
    if isinstance(body, (JsonBody, GraphQLBody)):
        try:
            tokens = split_pointer(point.name)
        except ValueError:
            return {}, False
    else:
        tokens = [point.name]
    if not tokens:
        return _as_schema(root), False
    schema = _as_schema(schema_at(root, tokens))
    parent = schema_at(root, tokens[:-1])
    return schema, tokens[-1] in required_names(parent)


def _container_points(value: Any, limit: int) -> list[InjectionPoint]:
    """Non-root, non-empty objects/arrays of a JSON body (fuzzed as a whole)."""
    out: list[InjectionPoint] = []

    def walk(node: Any, tokens: list[str], depth: int) -> None:
        if len(out) >= limit or depth > 4:
            return
        if isinstance(node, dict):
            items: list[tuple[str, Any]] = [(str(k), v) for k, v in node.items()]
        elif isinstance(node, list):
            items = [(str(i), v) for i, v in enumerate(node[:1])]
        else:
            return
        for token, child in items:
            if isinstance(child, (dict, list)) and child:
                kind = "object" if isinstance(child, dict) else "array"
                out.append(
                    InjectionPoint(
                        location=ParamLocation.BODY,
                        name=join_pointer([*tokens, token]),
                        json_type=kind,
                    )
                )
            walk(child, [*tokens, token], depth + 1)

    walk(value, [], 0)
    return out[:limit]


def fuzz_fields(
    endpoint: Endpoint,
    base: RequestSpec,
    *,
    surface: ApiSurface | None = None,
    limit: int,
    keep_path: bool = True,
) -> list[FuzzField]:
    """The fields of ``base`` to fuzz (path, query, form and JSON fields; no credentials).

    ``keep_path=False`` leaves the path parameters alone (they address an
    object the request must not leave).
    """
    try:
        points = injection_points(endpoint, base, surface=surface)
    except Exception as exc:  # a pathological request must not stop the phase
        logger.debug("no injection points for %s: %s", endpoint.key, exc)
        points = []
    body = base.body
    if isinstance(body, JsonBody):
        points = [*points, *_container_points(body.value, MAX_CONTAINERS)]
    elif isinstance(body, GraphQLBody) and body.variables:
        points = [*points, *_container_points(body.variables, MAX_CONTAINERS)]
    out: list[FuzzField] = []
    seen: set[tuple[ParamLocation, str]] = set()
    for point in points:
        if point.location not in (
            ParamLocation.PATH,
            ParamLocation.QUERY,
            ParamLocation.BODY,
        ):
            continue  # headers / cookies: values must stay header-safe
        if point.json_type == "file":
            continue
        if point.location == ParamLocation.PATH and (
            endpoint.method == "DELETE" or not keep_path
        ):
            continue  # never mutate the id of what a DELETE removes / we own
        if point.location == ParamLocation.BODY:
            if isinstance(body, RawBody) or body is None:
                continue  # XML / text bodies: whole-body probes only
            if isinstance(body, GraphQLBody) and base.method in ("GET", "HEAD"):
                continue
        key = (point.location, point.name)
        if key in seen:
            continue
        seen.add(key)
        schema, required = _field_info(endpoint, base, point)
        out.append(FuzzField(point=point, schema=schema, required=required))
        if len(out) >= limit:
            break
    return out


# --------------------------------------------------------------------------- oracle


def is_unhandled_error(exchange: Exchange) -> bool:
    """A real 5xx answer (not 501/503/505), not a client-side or transport error."""
    response = exchange.response
    if response is None or exchange.error_kind != ErrorKind.NONE:
        return False
    return 500 <= response.status <= 599 and response.status not in NOT_UNHANDLED


def error_signatures(text: str) -> list[SignatureHit]:
    """Stack-trace / database / driver error signatures in ``text``."""
    return [*find_stack_traces(text), *find_sql_errors(text), *find_nosql_errors(text)]


def leaked_signatures(
    attack: Sequence[Exchange], benign: Sequence[Exchange]
) -> list[SignatureHit]:
    """Signatures in the attack responses that no benign response contains."""
    known = {hit.label for ex in benign for hit in error_signatures(effective_text(ex))}
    out: list[SignatureHit] = []
    labels: set[str] = set()
    for ex in attack:
        for hit in error_signatures(effective_text(ex)):
            if hit.label in known or hit.label in labels:
                continue
            labels.add(hit.label)
            out.append(hit)
    return out


def _ascii(text: str, limit: int = 160) -> str:
    return _ascii_preview(text[:limit]) if text else ""


# --------------------------------------------------------------------------- phase


@dataclass
class _Target:
    endpoint: Endpoint
    base: RequestSpec
    baseline: Exchange
    #: The request addresses a resource the phase created (safe mode): its
    #: path parameters must not change.
    own_resource: bool = False


#: Coverage notes of the safe-mode rule "never overwrite what the scan did not create".
SKIP_UPDATE_NO_CREATE: Final = (
    "fuzz: skipped (PUT/PATCH on an existing object and no POST to create one "
    "of the scan's own; enable safety.destructive_mode to fuzz it)"
)
SKIP_UPDATE_CREATE_FAILED: Final = (
    "fuzz: skipped (PUT/PATCH on an existing object; creating one of the scan's "
    "own failed; enable safety.destructive_mode to fuzz it)"
)
SKIP_MUTATION: Final = (
    "fuzz: skipped (the mutation changes existing data; enable "
    "safety.destructive_mode to fuzz it)"
)


@dataclass
class _Unit:
    target: _Target
    point: InjectionPoint
    values: list[FuzzValue]
    json_location: bool


@dataclass
class _EndpointStats:
    sent: int = 0
    fields: int = 0
    findings: int = 0
    unhealthy: bool = False


@dataclass
class _RunState:
    stats: dict[str, _EndpointStats] = field(default_factory=dict)
    timeout_checks: int = 0
    halted: bool = False
    flaky: int = 0
    findings: int = 0
    #: Serialises "is the target down?" probes: when several concurrent lanes
    #: lose their connection at once, one benign control decides for all.
    probe_lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class FuzzPhase:
    """Schema-aware negative fuzzing (see the module docstring)."""

    name = PHASE
    critical = False
    sends_requests = True

    def __init__(self) -> None:
        self._state = _RunState()

    def enabled(self, config: ChaosKittenConfig) -> bool:
        return bool(config.scan.fuzz)

    async def run(self, ctx: EngineContext) -> None:
        self._state = state = _RunState()
        limits = FuzzLimits.for_level(ctx.config.scan.fuzz_level)
        profile = _profile(ctx)
        retargeted = await self._retarget_updates(ctx)
        units = self._plan(ctx, limits, retargeted)
        if not units:
            ctx.progress(self.name, 0, 0, force=True)
            ctx.log(
                "info", "fuzz: no endpoint with fuzzable fields and a usable baseline"
            )
            return

        async def worker(unit: _Unit) -> None:
            await self._run_unit(ctx, unit, profile)

        done = await ctx.run_bounded(
            self.name, units, worker, stop=lambda: state.halted
        )
        if state.halted:
            ctx.mark_incomplete("fuzz stopped early: the target stopped responding")
        elif done < len(units) and not ctx.cancelled:
            reason = ctx.budget_stop_reason() or "the scan stopped early"
            ctx.mark_incomplete(
                f"{reason}: {len(units) - done} fuzz field(s) not tested"
            )
        self._summarize(ctx, limits)

    # ------------------------------------------------------------ planning

    async def _retarget_updates(self, ctx: EngineContext) -> dict[str, _Target | None]:
        """Safe mode: the targets of operations that would overwrite existing objects.

        Each ``PUT`` / ``PATCH`` endpoint gets a resource of the scan's own
        (one per resource chain, created through the collection's ``POST``)
        and a fresh benign control on it; ``None`` means "do not fuzz" (the
        coverage note says why). Empty in ``safety.destructive_mode``.
        """
        if ctx.config.safety.destructive_mode:
            return {}
        in_scope = [e for e in ctx.endpoints if e.key not in ctx.skipped]
        chains: list[ResourceChain] | None = None
        created: dict[str, CreatedResource | None] = {}
        out: dict[str, _Target | None] = {}
        for endpoint in in_scope:
            key = endpoint.key
            base = ctx.base_requests.get(key)
            if base is None or base.destructive or not writes_existing_object(endpoint):
                continue
            if endpoint.graphql is not None:
                out[key] = None
                _note(ctx, key, SKIP_MUTATION)
                continue
            if chains is None:
                chains = build_chains(in_scope, require_read=False)
            chain = find_chain(chains, endpoint)
            if chain is None:
                out[key] = None
                _note(ctx, key, SKIP_UPDATE_NO_CREATE)
                continue
            if ctx.should_stop():
                return out
            if chain.create.key not in created:
                created[chain.create.key] = await create_resource(
                    ctx, chain, phase=PHASE
                )
            resource = created[chain.create.key]
            if resource is None:
                out[key] = None
                _note(ctx, key, SKIP_UPDATE_CREATE_FAILED)
                continue
            values = {**resource.spec.path_params, chain.id_param: resource.id}
            try:
                spec = build_baseline_request(
                    endpoint, surface=ctx.surface, path_values=values
                )
            except Exception as exc:  # a pathological schema: leave it alone
                logger.debug("no request for %s: %s", key, exc)
                out[key] = None
                continue
            spec = spec.model_copy(
                update={
                    "identity": base.identity,
                    "tags": {**base.tags, **spec.tags, "endpoint": key},
                }
            )
            control = await ctx.send(
                spec.model_copy(
                    update={
                        "tags": {**spec.tags, "phase": PHASE, "fuzz": "benign control"},
                        "retry": False,
                    }
                )
            )
            out[key] = _Target(
                endpoint=endpoint, base=spec, baseline=control, own_resource=True
            )
            _note(
                ctx,
                key,
                f"fuzz: fuzzed on a resource the scan created "
                f"({chain.create.key}, {chain.id_param}={resource.id!r})",
            )
        return out

    def _plan(
        self,
        ctx: EngineContext,
        limits: FuzzLimits,
        retargeted: dict[str, _Target | None] | None = None,
    ) -> list[_Unit]:
        destructive_ok = ctx.config.safety.destructive_mode
        retargeted = retargeted or {}
        units: list[_Unit] = []
        for endpoint in ctx.endpoints:
            key = endpoint.key
            if key in ctx.skipped:
                continue
            base = ctx.base_requests.get(key)
            if base is None:
                continue
            if base.destructive and not destructive_ok:
                _note(
                    ctx,
                    key,
                    "fuzz: skipped (destructive operation; enable safety.destructive_mode)",
                )
                continue
            own: _Target | None = None
            if key in retargeted:
                own = retargeted[key]
                if own is None:
                    continue  # safe mode: it would overwrite an existing object
                base = own.base
            elif not destructive_ok and writes_existing_object(endpoint):
                continue  # never retargeted (e.g. the scan ran out of budget)
            baseline = own.baseline if own is not None else ctx.baselines.get(key)
            if baseline is None or baseline.response is None:
                _note(ctx, key, "fuzz: skipped (the benign request got no response)")
                continue
            if baseline.response.status >= 500:
                _note(
                    ctx,
                    key,
                    f"fuzz: skipped (the benign request already fails with HTTP {baseline.response.status})",
                )
                continue
            if "endpoint" not in base.tags:
                base = base.model_copy(update={"tags": {**base.tags, "endpoint": key}})
            target = _Target(
                endpoint=endpoint,
                base=base,
                baseline=baseline,
                own_resource=own is not None,
            )
            stats = self._state.stats.setdefault(key, _EndpointStats())
            for item in fuzz_fields(
                endpoint,
                base,
                surface=ctx.surface,
                limit=limits.fields,
                keep_path=not target.own_resource,
            ):
                json_location = is_json_location(base, item.point)
                values = fuzz_values(
                    item.point.json_type,
                    item.schema,
                    location=item.point.location,
                    json_location=json_location,
                    required=item.required,
                    limits=limits,
                )
                if values:
                    units.append(_Unit(target, item.point, values, json_location))
                    stats.fields += 1
            probes = body_probes(base, limits)
            if probes:
                units.append(_Unit(target, BODY_POINT, probes, False))
                stats.fields += 1
        return units

    # ----------------------------------------------------------- execution

    def _stopped(self, ctx: EngineContext, key: str) -> bool:
        state = self._state
        return state.halted or ctx.should_stop() or state.stats[key].unhealthy

    async def _run_unit(
        self, ctx: EngineContext, unit: _Unit, profile: AttackProfile | None
    ) -> None:
        key = unit.target.endpoint.key
        stats = self._state.stats[key]
        for value in unit.values:
            if self._stopped(ctx, key):
                return
            spec = build_request(unit.target.base, unit.point, value)
            if spec is None:
                continue
            exchange = await ctx.send(spec)
            stats.sent += 1
            if exchange.error_kind == ErrorKind.BUDGET_EXHAUSTED:
                return
            if is_unhandled_error(exchange):
                if await self._confirm_error(ctx, unit, value, spec, exchange, profile):
                    return  # one finding per endpoint and field (or the endpoint broke)
                continue
            if exchange.error_kind == ErrorKind.TIMEOUT:
                await self._confirm_slow(ctx, unit, value, spec, exchange, profile)
                return  # timeouts are expensive: leave this field alone
            if exchange.error_kind in TRANSPORT_ERRORS:
                await self._connection_lost(ctx, unit.target, value, exchange)
                return

    async def _benign(self, ctx: EngineContext, target: _Target) -> Exchange:
        tags = {**target.base.tags, "phase": PHASE, "fuzz": "benign control"}
        return await ctx.send(
            target.base.model_copy(update={"tags": tags, "retry": False})
        )

    async def _connection_lost(
        self, ctx: EngineContext, target: _Target, value: FuzzValue, failed: Exchange
    ) -> None:
        """A malformed request got no HTTP answer: is the whole target down?

        A connection drop is not reported (the cause may be local or a proxy);
        when the benign control fails too, the phase stops instead of sending
        more input to a target that is not answering.
        """
        key = target.endpoint.key
        async with self._state.probe_lock:
            if self._stopped(ctx, key):
                return  # another lane already found the target down
            control = await self._benign(ctx, target)
            self._state.stats[key].sent += 1
            if control.response is None or control.response.status >= 500:
                if control.error_kind not in (
                    ErrorKind.BUDGET_EXHAUSTED,
                    ErrorKind.CANCELLED,
                ):
                    self._unhealthy(ctx, target, control, value.label)
                return
        _note(
            ctx,
            key,
            f"fuzz: no HTTP answer ({failed.error_kind.value}) to the input {value.label!r} "
            "while the benign request succeeded; not reported",
        )

    def _unhealthy(
        self, ctx: EngineContext, target: _Target, control: Exchange, label: str
    ) -> None:
        key = target.endpoint.key
        self._state.stats[key].unhealthy = True
        if control.response is not None:
            _note(
                ctx,
                key,
                f"fuzz: stopped — the benign request failed (HTTP {control.response.status}) "
                f"after the input {label!r}",
            )
            return
        if control.error_kind in TRANSPORT_ERRORS:
            self._state.halted = True
            ctx.warn(
                f"fuzz: the target stopped responding ({control.error_kind.value}) after the "
                f"input {label!r} was sent to {key}; fuzzing stopped"
            )

    async def _confirm_error(
        self,
        ctx: EngineContext,
        unit: _Unit,
        value: FuzzValue,
        spec: RequestSpec,
        first: Exchange,
        profile: AttackProfile | None,
    ) -> bool:
        """Re-send the input and a benign control; report a reproducible error.

        Returns true when the field (or endpoint) needs no more fuzzing.
        """
        target = unit.target
        if self._stopped(ctx, target.endpoint.key):
            return True
        repro = await ctx.send(spec)
        self._state.stats[target.endpoint.key].sent += 1
        if repro.error_kind in TRANSPORT_ERRORS:
            await self._connection_lost(ctx, target, value, repro)
            return True
        if not is_unhandled_error(repro):
            self._state.flaky += 1
            return False
        control = await self._benign(ctx, target)
        self._state.stats[target.endpoint.key].sent += 1
        if control.response is None or control.response.status >= 500:
            if control.error_kind not in (
                ErrorKind.BUDGET_EXHAUSTED,
                ErrorKind.CANCELLED,
            ):
                self._unhealthy(ctx, target, control, value.label)
            return True
        hits = leaked_signatures([first, repro], [target.baseline, control])
        finding = _error_finding(
            unit, value, first, repro, target.baseline, hits, profile
        )
        await ctx.add_finding(finding)
        self._state.stats[target.endpoint.key].findings += 1
        self._state.findings += 1
        return True

    async def _confirm_slow(
        self,
        ctx: EngineContext,
        unit: _Unit,
        value: FuzzValue,
        spec: RequestSpec,
        first: Exchange,
        profile: AttackProfile | None,
    ) -> None:
        state = self._state
        target = unit.target
        key = target.endpoint.key
        if state.timeout_checks >= MAX_TIMEOUT_CHECKS or self._stopped(ctx, key):
            return
        state.timeout_checks += 1
        repro = await ctx.send(spec)
        state.stats[key].sent += 1
        if repro.error_kind != ErrorKind.TIMEOUT:
            return
        control = await self._benign(ctx, target)
        state.stats[key].sent += 1
        if control.response is None:
            if control.error_kind not in (
                ErrorKind.BUDGET_EXHAUSTED,
                ErrorKind.CANCELLED,
            ):
                self._unhealthy(ctx, target, control, value.label)
            return
        await ctx.add_finding(
            _slow_finding(unit, value, first, repro, control, profile, ctx)
        )
        state.stats[key].findings += 1
        state.findings += 1

    # ------------------------------------------------------------- summary

    def _summarize(self, ctx: EngineContext, limits: FuzzLimits) -> None:
        state = self._state
        sent = sum(s.sent for s in state.stats.values())
        tested = 0
        for key, stats in state.stats.items():
            if not stats.sent:
                continue
            tested += 1
            text = f"fuzz (level {limits.level}): {stats.sent} malformed request(s) on {stats.fields} field(s)"
            text += (
                f", {stats.findings} issue(s)"
                if stats.findings
                else ", no unhandled error"
            )
            _note(ctx, key, text)
        message = (
            f"fuzz: sent {sent} malformed request(s) to {tested} endpoint(s) "
            f"(level {limits.level}); {state.findings} issue(s)"
        )
        if state.flaky:
            message += f"; {state.flaky} non-reproducible server error(s) ignored"
        ctx.log("info", message)


# --------------------------------------------------------------------------- findings


def _profile(ctx: EngineContext) -> AttackProfile | None:
    found = ctx.profiles_for("fuzz")
    return found[0] if found else None


def _merge(*groups: Sequence[str]) -> list[str]:
    out: list[str] = []
    for group in groups:
        for item in group:
            if item not in out:
                out.append(item)
    return out


def _error_finding(
    unit: _Unit,
    value: FuzzValue,
    first: Exchange,
    repro: Exchange,
    baseline: Exchange,
    hits: Sequence[SignatureHit],
    profile: AttackProfile | None,
) -> Finding:
    endpoint = unit.target.endpoint
    point = unit.point
    status = first.response.status if first.response is not None else 0
    base_status = baseline.response.status if baseline.response is not None else 0
    verbose = bool(hits)
    where = (
        "the request body"
        if point.name == "" and point.location == ParamLocation.BODY
        else (f"{point.location.value} field {point.display_name!r}")
    )
    description = (
        f"Sending {value.label} in {where} of {endpoint.method} {endpoint.path} made the server "
        f"answer HTTP {status} twice in a row, while the benign request answers HTTP {base_status} "
        "before and after. The input reaches code that does not handle it: an unhandled "
        "exception, which often hides a missing validation, an injection or a denial-of-service "
        "vector."
    )
    if verbose:
        labels = ", ".join(h.label for h in hits)
        description += (
            f" The error response also discloses internal details ({labels}) that the benign "
            "response does not contain."
        )
    cwe = _merge(
        profile.cwe if profile else ["CWE-20"],
        ["CWE-755"],
        ["CWE-209"] if verbose else [],
    )
    owasp = list(profile.owasp) if profile else ["API8:2023 Security Misconfiguration"]
    matched = [f"HTTP {status} on {value.label} (reproduced)"]
    matched.extend(f"{h.label}: {_ascii(h.matched, 100)}" for h in hits)
    return make_finding(
        rule_id="fuzz.unhandled-error",
        title="Unhandled server error with verbose details on malformed input"
        if verbose
        else "Unhandled server error on malformed input",
        severity=Severity.MEDIUM if verbose else Severity.LOW,
        confidence=Confidence.FIRM,
        description=description,
        evidence=Evidence(
            summary=f"{value.label} → HTTP {status} (twice); benign request → HTTP {base_status}.",
            matched=matched,
            exchanges=[first, repro],
            baseline=baseline,
        ),
        method=endpoint.method,
        path=endpoint.path,
        category=profile.category if profile else "other",
        profile=profile,
        point=point,
        payload=value.preview(unit.json_location),
        cwe=cwe,
        owasp=owasp,
        remediation=profile.remediation if profile else DEFAULT_REMEDIATION,
        references=list(profile.references) if profile else list(DEFAULT_REFERENCES),
        tags=_merge(profile.tags if profile else ["fuzzing"], ["unhandled-error"]),
    )


def _slow_finding(
    unit: _Unit,
    value: FuzzValue,
    first: Exchange,
    repro: Exchange,
    control: Exchange,
    profile: AttackProfile | None,
    ctx: EngineContext,
) -> Finding:
    endpoint = unit.target.endpoint
    point = unit.point
    timeout = ctx.config.executor.timeout.total
    control_ms = control.response.elapsed_ms if control.response is not None else 0.0
    return make_finding(
        rule_id="fuzz.slow-response",
        title="Slow response to malformed input",
        severity=Severity.INFO,
        confidence=Confidence.TENTATIVE,
        description=(
            f"{endpoint.method} {endpoint.path} did not answer within the request timeout "
            f"({timeout:g}s) twice in a row when {point.location.value} field "
            f"{point.display_name!r} carried {value.label}, while the benign request answered "
            f"in {control_ms:.0f} ms. This may point to expensive processing of unvalidated "
            "input (a possible denial-of-service vector); timing depends on the network and the "
            "server load, so verify manually."
        ),
        evidence=Evidence(
            summary=f"{value.label} timed out twice; the benign request answered in {control_ms:.0f} ms.",
            matched=[f"timeout after {timeout:g}s (twice)"],
            exchanges=[first, repro, control],
            baseline=unit.target.baseline,
        ),
        method=endpoint.method,
        path=endpoint.path,
        category="resource-consumption",
        profile=profile,
        point=point,
        payload=value.preview(unit.json_location),
        cwe=["CWE-400"],
        owasp=["API4:2023 Unrestricted Resource Consumption"],
        remediation=(
            "Bound the work done per request: validate sizes and types before processing, cap "
            "collection sizes, nesting depth and string lengths, and set server-side timeouts."
        ),
        references=["https://cwe.mitre.org/data/definitions/400.html"],
        tags=["fuzzing", "slow-response"],
    )


def _note(ctx: EngineContext, key: str, text: str) -> None:
    """Attach a short note to an endpoint's coverage record (deduplicated, capped)."""
    record = ctx.coverage.get(key)
    if record is None or text in record.notes or len(record.notes) >= MAX_NOTES:
        return
    record.notes.append(text)


__all__ = [
    "BODY_POINT",
    "SKIP_MUTATION",
    "SKIP_UPDATE_CREATE_FAILED",
    "SKIP_UPDATE_NO_CREATE",
    "FuzzField",
    "FuzzLimits",
    "FuzzPhase",
    "FuzzValue",
    "body_probes",
    "build_request",
    "dump_json",
    "error_signatures",
    "fuzz_fields",
    "fuzz_values",
    "is_json_location",
    "is_unhandled_error",
    "json_with",
    "leaked_signatures",
    "nested_array",
    "nested_object",
]
