"""Generate realistic, schema-valid example values.

Baseline requests must be *valid* (otherwise the target rejects them before
any interesting code runs) and *benign* (a baseline must never escalate
privileges or delete data). The generator therefore:

* prefers author-provided values (``const``, ``example``, ``examples``,
  ``default``) when they match the declared type;
* picks the least-privileged ``enum`` member (``user`` over ``admin``);
* is format-aware (email, uuid, date-time, uri, ipv4/6, byte, binary…) and
  field-name-aware (``email``, ``phone``, ``page``, ``limit``…);
* honours numeric ranges (incl. exclusive bounds and ``multipleOf``), string
  length limits and simple ``pattern`` regexes;
* leaves ``readOnly`` properties out of request examples, defaults booleans to
  ``false``, and is fully deterministic;
* always fills required properties, but optional ones only in the first few
  nesting levels (deep optional sub-objects bloat baselines without making
  them more valid);
* is bounded (depth, property count, node budget), so hostile or recursive
  schemas always terminate.
"""

from __future__ import annotations

import importlib
import math
import re
from functools import lru_cache
from typing import Any, Final

from chaos_kitten.ingest.schemas import (
    DISCRIMINATOR_VALUE_KEY,
    first_variant,
    is_placeholder,
    json_type_of,
    normalize_schema,
    object_properties,
    primary_type,
    required_names,
)

_MAX_DEPTH: Final = 10
_MAX_OPTIONAL_DEPTH: Final = 4
_MAX_PROPERTIES: Final = 64
_MAX_ARRAY_ITEMS: Final = 5
_MAX_NODES: Final = 2_000
_MAX_STRING: Final = 256
_MAX_PATTERN: Final = 512

_UUID: Final = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
_DATE: Final = "2024-01-15"
_DATE_TIME: Final = "2024-01-15T12:00:00Z"

_PRIVILEGED: Final = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "superuser",
        "super_admin",
        "superadmin",
        "owner",
        "sudo",
        "system",
        "staff",
        "internal",
        "debug",
        "god",
        "all",
        "*",
        "delete",
        "write",
    }
)

_FORMAT_EXAMPLES: Final[dict[str, Any]] = {
    "date-time": _DATE_TIME,
    "date": _DATE,
    "time": "12:00:00",
    "duration": "P1D",
    "email": "kitten@example.com",
    "idn-email": "kitten@example.com",
    "uuid": _UUID,
    "guid": _UUID,
    "uri": "https://example.com/",
    "url": "https://example.com/",
    "iri": "https://example.com/",
    "uri-reference": "/example",
    "iri-reference": "/example",
    "uri-template": "https://example.com/{id}",
    "hostname": "example.com",
    "idn-hostname": "example.com",
    "ipv4": "192.0.2.10",
    "ipv6": "2001:db8::10",
    "byte": "Y2hhb3Mga2l0dGVu",
    "base64": "Y2hhb3Mga2l0dGVu",
    "binary": "chaos kitten",
    "password": "Kitten-Passw0rd!",
    "json-pointer": "/example",
    "relative-json-pointer": "0",
    "regex": "^kitten$",
    "phone": "+15555550123",
    "int32": "1",
    "int64": "1",
    "decimal": "1.50",
    "double": "1.5",
    "float": "1.5",
}

# (tokens that must all appear in the field name, value). First match wins.
_NAME_STRINGS: Final[tuple[tuple[tuple[str, ...], str], ...]] = (
    (("email",), "kitten@example.com"),
    (("mail",), "kitten@example.com"),
    (("password",), "Kitten-Passw0rd!"),
    (("passwd",), "Kitten-Passw0rd!"),
    (("pwd",), "Kitten-Passw0rd!"),
    (("username",), "chaoskitten"),
    (("user", "name"), "chaoskitten"),
    (("login",), "chaoskitten"),
    (("nickname",), "chaoskitten"),
    (("first", "name"), "Chaos"),
    (("given", "name"), "Chaos"),
    (("last", "name"), "Kitten"),
    (("family", "name"), "Kitten"),
    (("surname",), "Kitten"),
    (("phone",), "+15555550123"),
    (("mobile",), "+15555550123"),
    (("uuid",), _UUID),
    (("guid",), _UUID),
    (("url",), "https://example.com/"),
    (("uri",), "https://example.com/"),
    (("link",), "https://example.com/"),
    (("website",), "https://example.com/"),
    (("homepage",), "https://example.com/"),
    (("href",), "https://example.com/"),
    (("callback",), "https://example.com/callback"),
    (("redirect",), "https://example.com/"),
    (("avatar",), "https://example.com/kitten.png"),
    (("image",), "https://example.com/kitten.png"),
    (("ip",), "192.0.2.10"),
    (("hostname",), "example.com"),
    (("host",), "example.com"),
    (("domain",), "example.com"),
    (("country",), "US"),
    (("currency",), "USD"),
    (("language",), "en"),
    (("lang",), "en"),
    (("locale",), "en-US"),
    (("timezone",), "UTC"),
    (("tz",), "UTC"),
    (("city",), "Springfield"),
    (("street",), "1 Example Street"),
    (("address",), "1 Example Street"),
    (("zip",), "12345"),
    (("postal",), "12345"),
    (("postcode",), "12345"),
    (("birthday",), _DATE),
    (("dob",), _DATE),
    (("date",), _DATE),
    (("timestamp",), _DATE_TIME),
    (("datetime",), _DATE_TIME),
    (("at",), _DATE_TIME),
    (("time",), _DATE_TIME),
    (("color",), "orange"),
    (("colour",), "orange"),
    (("slug",), "chaos-kitten"),
    (("title",), "Example title"),
    (("subject",), "Example subject"),
    (("description",), "Hello from Chaos Kitten"),
    (("summary",), "Hello from Chaos Kitten"),
    (("comment",), "Hello from Chaos Kitten"),
    (("content",), "Hello from Chaos Kitten"),
    (("message",), "Hello from Chaos Kitten"),
    (("text",), "Hello from Chaos Kitten"),
    (("body",), "Hello from Chaos Kitten"),
    (("bio",), "Hello from Chaos Kitten"),
    (("note",), "Hello from Chaos Kitten"),
    (("name",), "Chaos Kitten"),
    (("q",), "kitten"),
    (("query",), "kitten"),
    (("search",), "kitten"),
    (("keyword",), "kitten"),
    (("term",), "kitten"),
    (("tag",), "kitten"),
    (("order",), "asc"),
    (("direction",), "asc"),
    (("sort",), "id"),
    (("status",), "active"),
    (("version",), "1.0"),
    (("id",), "1"),
)

_NAME_INTS: Final[tuple[tuple[tuple[str, ...], int], ...]] = (
    (("page", "size"), 10),
    (("per", "page"), 10),
    (("limit",), 10),
    (("size",), 10),
    (("count",), 10),
    (("page",), 1),
    (("offset",), 0),
    (("skip",), 0),
    (("age",), 30),
    (("year",), 2024),
    (("month",), 1),
    (("day",), 15),
    (("port",), 8080),
    (("price",), 10),
    (("amount",), 10),
    (("quantity",), 1),
    (("qty",), 1),
    (("id",), 1),
)

_NAME_NUMBERS: Final[tuple[tuple[tuple[str, ...], float], ...]] = (
    (("price",), 9.99),
    (("amount",), 9.99),
    (("cost",), 9.99),
    (("total",), 9.99),
    (("lat",), 37.7749),
    (("latitude",), 37.7749),
    (("lon",), -122.4194),
    (("lng",), -122.4194),
    (("longitude",), -122.4194),
    (("rating",), 4.5),
    (("score",), 4.5),
    (("percent",), 50.0),
)

_PATTERN_CANDIDATES: Final = (
    "test",
    "abc",
    "ABC",
    "123",
    "1",
    "a1",
    "A1",
    "abc123",
    "Abc123",
    "test-1",
    "test_1",
    "a",
    "kitten@example.com",
    _DATE,
    _DATE_TIME,
    "https://example.com/",
    "+15555550123",
    "12345",
    "US",
    "USD",
    "en",
    "ABCDEF",
    "abcdef",
    "123456",
    _UUID,
    "0",
    # Typical password policies (upper + lower + digit, optionally a symbol).
    "Kitten123",
    "Kitten123!",
)

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_SPLIT = re.compile(r"[^a-zA-Z0-9]+")

try:  # Python >= 3.11
    _sre_parse: Any = importlib.import_module("re._parser")
except ImportError:  # pragma: no cover - Python 3.10
    _sre_parse = importlib.import_module("sre_parse")


class _Unset:
    """Sentinel: no value could be generated (cyclic/truncated schema)."""


UNSET: Final = _Unset()


def name_tokens(name: str | None) -> list[str]:
    """Split ``userEmail`` / ``user_email`` / ``user-email`` into lowercase tokens."""
    if not name:
        return []
    return [t.lower() for t in _SPLIT.split(_CAMEL.sub("_", name)) if t]


def _match_name(
    tokens: list[str], table: tuple[tuple[tuple[str, ...], Any], ...]
) -> Any:
    """First table value whose tokens all appear in ``tokens`` (or a long suffix match)."""
    if not tokens:
        return None
    joined = "".join(tokens)
    for required, value in table:
        if len(required) == 1:
            if required[0] in tokens or (
                len(required[0]) > 4 and joined.endswith(required[0])
            ):
                return value
        elif all(t in tokens for t in required):
            return value
    return None


_NAME_TABLES: Final[dict[str, tuple[tuple[tuple[str, ...], Any], ...]]] = {
    "string": _NAME_STRINGS,
    "integer": _NAME_INTS,
    "number": _NAME_NUMBERS,
}


@lru_cache(maxsize=4096)
def _name_value(name: str | None, kind: str) -> Any:
    """Realistic value of JSON type ``kind`` for a field called ``name`` (cached)."""
    return _match_name(name_tokens(name), _NAME_TABLES[kind])


def _type_matches(value: Any, expected: str | None) -> bool:
    if expected is None or value is None:
        return value is not None
    actual = json_type_of(value)
    if expected == "number":
        return actual in ("number", "integer")
    return actual == expected


def _benign_enum_value(values: list[Any]) -> Any:
    candidates = [v for v in values if v is not None] or values
    for value in candidates:
        if str(value).strip().lower() not in _PRIVILEGED:
            return value
    return candidates[0]


class _Generator:
    def __init__(self, *, include_read_only: bool) -> None:
        self.include_read_only = include_read_only
        self.budget = _MAX_NODES

    # -- entry ------------------------------------------------------------------

    def value(self, schema: Any, name: str | None, depth: int) -> Any:
        self.budget -= 1
        if self.budget < 0 or depth > _MAX_DEPTH:
            return UNSET
        if not isinstance(schema, dict):
            return self.string({}, name)
        if is_placeholder(schema):
            return UNSET
        if "allOf" in schema:
            schema = normalize_schema(schema)
        schema = first_variant(schema)
        kind = primary_type(schema)

        explicit = self.explicit(schema, kind)
        if explicit is not UNSET and not (
            kind == "object" and object_properties(schema)
        ):
            return explicit

        if kind == "null":
            return None
        if kind == "boolean":
            return False
        if kind == "integer":
            return self.integer(schema, name)
        if kind == "number":
            return self.number(schema, name)
        if kind == "array":
            return self.array(schema, name, depth)
        if kind == "object":
            overrides = explicit if isinstance(explicit, dict) else {}
            return self.object(schema, depth, overrides)
        return self.string(schema, name)

    def explicit(self, schema: dict[str, Any], kind: str | None) -> Any:
        if "const" in schema:
            return schema["const"]
        for key in ("example", "x-example"):
            if key in schema and _type_matches(schema[key], kind):
                return schema[key]
        examples = schema.get("examples")
        if isinstance(examples, list) and examples and _type_matches(examples[0], kind):
            return examples[0]
        if isinstance(examples, dict) and examples:
            first = next(iter(examples.values()))
            if isinstance(first, dict) and "value" in first:
                first = first["value"]
            if _type_matches(first, kind):
                return first
        if "default" in schema and _type_matches(schema["default"], kind):
            return schema["default"]
        enum = schema.get("enum")
        if isinstance(enum, list) and enum:
            return _benign_enum_value(enum)
        return UNSET

    # -- scalars ----------------------------------------------------------------

    def string(self, schema: dict[str, Any], name: str | None) -> str:
        fmt = schema.get("format")
        value: Any = _FORMAT_EXAMPLES.get(fmt) if isinstance(fmt, str) else None
        if value is None:
            value = _name_value(name, "string") or "test"
        text = str(value)
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and pattern and len(pattern) <= _MAX_PATTERN:
            min_len, max_len = _length_bounds(schema)
            text = _satisfy_pattern(pattern, text, min_len=min_len, max_len=max_len)
            if len(text) >= min_len:
                # Already as long as the (capped) minLength: padding with "x"
                # would only break the pattern, so just honour maxLength.
                return text if max_len is None else text[:max_len]
        return _fit_length(text, schema)

    def integer(self, schema: dict[str, Any], name: str | None) -> int:
        preferred = _name_value(name, "integer")
        value = _pick_number(
            schema, preferred if preferred is not None else 1, integer=True
        )
        return int(value)

    def number(self, schema: dict[str, Any], name: str | None) -> float | int:
        preferred = _name_value(name, "number")
        value = _pick_number(
            schema, preferred if preferred is not None else 1.5, integer=False
        )
        return value

    # -- containers -------------------------------------------------------------

    def array(self, schema: dict[str, Any], name: str | None, depth: int) -> list[Any]:
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and max_items <= 0:
            return []
        min_items = schema.get("minItems")
        count = min_items if isinstance(min_items, int) and min_items > 0 else 1
        count = min(count, _MAX_ARRAY_ITEMS)
        items = schema.get("items")
        if isinstance(schema.get("prefixItems"), list) and schema["prefixItems"]:
            items = schema["prefixItems"][0]
        singular = name[:-1] if name and name.endswith("s") and len(name) > 3 else name
        out: list[Any] = []
        for index in range(count):
            item = self.value(
                items if isinstance(items, dict) else {}, singular, depth + 1
            )
            if item is UNSET:
                break
            if index and schema.get("uniqueItems") and item in out:
                item = _vary(item, index)
            out.append(item)
        return out

    def object(
        self, schema: dict[str, Any], depth: int, overrides: dict[str, Any]
    ) -> Any:
        props = object_properties(schema)
        required = set(required_names(schema))
        out: dict[str, Any] = {}
        for prop_name, prop_schema in list(props.items())[:_MAX_PROPERTIES]:
            read_only = prop_schema.get("readOnly") is True
            if read_only and not self.include_read_only:
                continue
            if (
                depth > _MAX_OPTIONAL_DEPTH
                and prop_name not in required
                and prop_name not in overrides
            ):
                continue
            if prop_name in overrides and not read_only:
                out[prop_name] = overrides[prop_name]
                continue
            value = self.value(prop_schema, prop_name, depth + 1)
            if value is UNSET:
                if prop_name in required:
                    out[prop_name] = (
                        {} if primary_type(prop_schema) == "object" else None
                    )
                continue
            out[prop_name] = value
        if not props:
            if overrides:
                return dict(overrides)
            additional = schema.get("additionalProperties")
            if isinstance(additional, dict) and additional:
                value = self.value(additional, "key", depth + 1)
                if value is not UNSET:
                    out["key"] = value
        discriminator = discriminator_choice(schema)
        if discriminator is not None and discriminator[0] not in overrides:
            prop_name, chosen = discriminator
            prop_schema = props.get(prop_name)
            prop_schema = prop_schema if isinstance(prop_schema, dict) else {}
            allowed: list[Any] | None = None
            if isinstance(prop_schema.get("enum"), list):
                allowed = prop_schema["enum"]
            elif "const" in prop_schema:
                allowed = [prop_schema["const"]]
            # An enum/const on the property itself is the stricter statement:
            # only a value it allows may replace the generated one.
            if chosen is not None and (allowed is None or chosen in allowed):
                out[prop_name] = chosen
        return out


def discriminator_choice(schema: Any) -> tuple[str, Any] | None:
    """``(property, value)`` selecting this schema's polymorphic variant, if any.

    The value is the branch annotation the parser recorded
    (:data:`DISCRIMINATOR_VALUE_KEY`: the ``mapping`` key or schema name of
    the chosen ``oneOf`` branch / ``allOf`` subtype), else the first
    ``mapping`` key, else ``None`` (unknown: keep the generated value).
    Handles the OpenAPI 3 object form and the Swagger 2.0 string form.
    """
    if not isinstance(schema, dict):
        return None
    raw = schema.get("discriminator")
    mapping: Any = None
    if isinstance(raw, dict):
        prop = raw.get("propertyName")
        mapping = raw.get("mapping")
    else:
        prop = raw
    if not isinstance(prop, str) or not prop:
        return None
    value = schema.get(DISCRIMINATOR_VALUE_KEY)
    if isinstance(value, str) and value:
        return prop, value
    if isinstance(mapping, dict) and mapping:
        return prop, str(next(iter(mapping)))
    return prop, None


def _vary(item: Any, index: int) -> Any:
    if isinstance(item, bool):
        return not item
    if isinstance(item, (int, float)):
        return item + index
    if isinstance(item, str):
        return f"{item}{index}"
    return item


def _length_bounds(schema: dict[str, Any]) -> tuple[int, int | None]:
    """``(minLength, maxLength)`` of a string schema (``0`` / ``None`` when absent)."""
    min_len = schema.get("minLength")
    max_len = schema.get("maxLength")
    low = min(min_len, _MAX_STRING) if isinstance(min_len, int) and min_len > 0 else 0
    high = max_len if isinstance(max_len, int) and max_len >= 0 else None
    return low, high


def _fit_length(text: str, schema: dict[str, Any]) -> str:
    max_len = schema.get("maxLength")
    min_len = schema.get("minLength")
    if isinstance(min_len, int) and min_len > len(text):
        text = (text + "x" * min(min_len, _MAX_STRING))[: max(min_len, len(text))]
    if isinstance(max_len, int) and max_len >= 0 and len(text) > max_len:
        text = text[:max_len]
    return text


def _num(value: Any) -> float | None:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    ):
        return float(value)
    return None


def _pick_number(
    schema: dict[str, Any], preferred: float, *, integer: bool
) -> float | int:
    """A value near ``preferred`` honouring min/max (incl. exclusive) and multipleOf."""
    lo, hi = -math.inf, math.inf
    step = 1.0 if integer else 0.01
    minimum, maximum = _num(schema.get("minimum")), _num(schema.get("maximum"))
    raw_ex_min, raw_ex_max = (
        schema.get("exclusiveMinimum"),
        schema.get("exclusiveMaximum"),
    )
    ex_min, ex_max = _num(raw_ex_min), _num(raw_ex_max)
    if minimum is not None:
        lo = minimum + (step if raw_ex_min is True else 0.0)
    if ex_min is not None:  # OAS 3.1 numeric form
        lo = max(lo, ex_min + step)
    if maximum is not None:
        hi = maximum - (step if raw_ex_max is True else 0.0)
    if ex_max is not None:
        hi = min(hi, ex_max - step)
    value = min(max(float(preferred), lo), hi) if lo <= hi else lo
    multiple = _num(schema.get("multipleOf"))
    if multiple is not None and multiple > 0:
        candidate = math.ceil(value / multiple) * multiple
        if candidate > hi:
            candidate = math.floor(value / multiple) * multiple
        value = candidate
    if not math.isfinite(value):
        value = float(preferred)
    if integer:
        return math.ceil(value) if value < hi else math.floor(value)
    return round(value, 6)


# --------------------------------------------------------------------------- patterns

# Spec ``pattern``s are untrusted regexes and Python's ``re`` backtracks, so a
# pattern is only ever *executed* on a string when a static bound of its
# backtracking work for that string's length is small (:func:`_match_work`).
# Patterns with an ambiguous body under a repeat (``(a+)+``, ``(?:a|a){40}``),
# back-references or constructs the analysis does not know are never run:
# the synthesized string, built to match by construction, is used instead.
_MATCH_BUDGET: Final = 100_000
_COST_CAP: Final = 1 << 40
_REPEAT_OPS: Final = frozenset({"MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"})
_ATOM_OPS: Final = frozenset({"LITERAL", "NOT_LITERAL", "ANY", "IN", "CATEGORY", "AT"})
_ANCHORS: Final = frozenset({"AT_BEGINNING", "AT_BEGINNING_STRING"})
_MAX_ANALYSIS_DEPTH: Final = 40


class _SpecPattern:
    """A parsed and compiled spec ``pattern`` that is only run when provably cheap."""

    __slots__ = ("anchored", "regex", "tree")

    def __init__(self, tree: Any, regex: re.Pattern[str]) -> None:
        self.tree = tree
        self.regex = regex
        first = tree[0] if len(tree) else None
        self.anchored = (
            first is not None and str(first[0]) == "AT" and str(first[1]) in _ANCHORS
        )

    def matches(self, text: str) -> bool | None:
        """``True``/``False``, or ``None`` when running the regex could be too slow."""
        if _match_work(self.tree, len(text), anchored=self.anchored) > _MATCH_BUDGET:
            return None
        try:
            return self.regex.search(text) is not None
        except RecursionError:  # pragma: no cover - defensive
            return None


@lru_cache(maxsize=1024)
def _spec_pattern(pattern: str) -> _SpecPattern | None:
    try:
        tree = _sre_parse.parse(pattern)
        regex = re.compile(pattern)
    except (re.error, RecursionError, OverflowError, ValueError, TypeError, IndexError):
        return None
    return _SpecPattern(tree, regex)


def _match_work(tree: Any, length: int, *, anchored: bool) -> int:
    """Upper bound of the steps ``re.search`` may take on a ``length``-char string.

    The bound enumerates every backtracking path of the pattern (see
    :func:`_cost`) and multiplies by the number of start positions for
    unanchored patterns. Unanalysable patterns get a bound above any budget.
    """
    cost = _cost(tree, length, 0)
    if cost is None:
        return _MATCH_BUDGET + 1
    starts = 1 if anchored else length + 1
    return min(cost[1] * starts, _COST_CAP)


def _cost(tree: Any, length: int, depth: int) -> tuple[int, int] | None:
    """``(paths, work)`` of a regex sequence on a ``length``-char input.

    ``paths`` is how many ways the sequence may match (what a later element
    can force it to backtrack through) and ``work`` the steps needed to
    enumerate all of them. ``None`` means exponential or unknown: a repeat
    (other than ``?``) whose body can match in more than one way
    (``(a+)+``, ``(?:a|a){40}``), back-references, conditional groups and any
    construct this analysis does not model. Lookarounds and atomic groups
    never backtrack once matched, so they only add work.
    """
    if depth > _MAX_ANALYSIS_DEPTH:
        return None
    paths, work = 1, 0
    for op, arg in tree:
        name = str(op)
        if name in _ATOM_OPS:
            element = (1, 1)
        elif name in _REPEAT_OPS:
            low, high, sub = int(arg[0]), int(arg[1]), arg[2]
            inner = _cost(sub, length, depth + 1)
            if inner is None:
                return None
            if high > 1 and inner[0] > 1:
                return None  # nested / alternated quantifier: exponential
            count = max(min(high, length + 1), 1)
            if name == "POSSESSIVE_REPEAT":
                element = (1, count * inner[1])
            elif high > 1:
                element = (max(count - low + 1, 1), count * inner[1])
            else:
                element = (inner[0] + (1 if low == 0 else 0), inner[1] + 1)
        elif name == "SUBPATTERN":
            sub_cost = _cost(arg[-1], length, depth + 1)
            if sub_cost is None:
                return None
            element = sub_cost
        elif name in ("ATOMIC_GROUP", "ASSERT", "ASSERT_NOT"):
            sub_cost = _cost(
                arg if name == "ATOMIC_GROUP" else arg[1], length, depth + 1
            )
            if sub_cost is None:
                return None
            element = (1, sub_cost[1])
        elif name == "BRANCH":
            alt_paths, alt_work = 0, 0
            for alternative in arg[1]:
                alt_cost = _cost(alternative, length, depth + 1)
                if alt_cost is None:
                    return None
                alt_paths += alt_cost[0]
                alt_work += alt_cost[1]
            element = (max(alt_paths, 1), max(alt_work, 1))
        else:  # GROUPREF, GROUPREF_EXISTS, unknown opcodes
            return None
        # Every way the prefix can match retries this element.
        work = min(work + paths * element[1], _COST_CAP)
        paths = min(paths * element[0], _COST_CAP)
    return paths, work


def _satisfy_pattern(
    pattern: str, preferred: str, *, min_len: int = 0, max_len: int | None = None
) -> str:
    """A string matching ``pattern`` within ``[min_len, max_len]`` (best effort).

    Preference order: ``preferred``, a string synthesized from the pattern
    (stretched to ``min_len``), a fixed list of common candidates. Hostile
    patterns are never executed when that could backtrack catastrophically;
    the synthesized string is then trusted without verification.
    """
    compiled = _spec_pattern(pattern)
    if compiled is None:
        return preferred

    def fits(text: str) -> bool:
        return len(text) >= min_len and (max_len is None or len(text) <= max_len)

    if fits(preferred) and compiled.matches(preferred):
        return preferred
    synthesized = _synthesize(compiled.tree, min_len=min_len)
    if synthesized is not None and fits(synthesized):
        verdict = compiled.matches(synthesized)
        if verdict is True or verdict is None:  # None: not verifiable, built to match
            return synthesized
    for candidate in _PATTERN_CANDIDATES:
        if fits(candidate) and compiled.matches(candidate):
            return candidate
    return synthesized if synthesized is not None else preferred


class _Synth:
    """Output buffer of :func:`_emit`; ``extra`` characters go to variable repeats."""

    __slots__ = ("extra", "out")

    def __init__(self, extra: int) -> None:
        self.out: list[str] = []
        self.extra = extra


def _synthesize(tree: Any, *, min_len: int = 0) -> str | None:
    """Build a string matching a simple regex by walking its parse tree.

    Variable repeats are first emitted at their minimum; when the result is
    shorter than ``min_len`` the missing characters are produced by extra
    repetitions of the repeats that allow them (``^[0-9]+$`` with
    ``minLength: 8`` gives ``11111111``, never ``1xxxxxxx``).
    """
    try:
        state = _Synth(0)
        _emit(tree, state, 0)
        missing = min(min_len, _MAX_STRING) - len(state.out)
        if missing > 0:
            stretched = _Synth(missing)
            _emit(tree, stretched, 0)
            state = stretched
    except Exception:
        return None
    text = "".join(state.out)
    return text if len(text) <= _MAX_STRING else text[:_MAX_STRING]


def _emit(tree: Any, state: _Synth, depth: int) -> None:
    out = state.out
    if depth > 20 or len(out) > _MAX_STRING:
        return
    for op, arg in tree:
        name = str(op)
        if name == "LITERAL":
            out.append(chr(arg))
        elif name == "NOT_LITERAL":
            out.append("a" if chr(arg) != "a" else "b")
        elif name == "ANY":
            out.append("a")
        elif name == "IN":
            out.append(_char_from_class(arg))
        elif name in _REPEAT_OPS:
            low, high, sub = int(arg[0]), int(arg[1]), arg[2]
            count = min(max(low, 1), _MAX_STRING) if high >= 1 else 0
            for _ in range(count):
                _emit(sub, state, depth + 1)
            while state.extra > 0 and count < high and len(out) <= _MAX_STRING:
                before = len(out)
                _emit(sub, state, depth + 1)
                grown = len(out) - before
                if grown <= 0:
                    break
                state.extra -= grown
                count += 1
        elif name == "SUBPATTERN":
            _emit(arg[-1], state, depth + 1)
        elif name == "ATOMIC_GROUP":
            _emit(arg, state, depth + 1)
        elif name == "BRANCH":
            _emit(arg[1][0], state, depth + 1)
        elif name == "CATEGORY":
            out.append(_char_for_category(str(arg)))
        elif name in ("AT", "ASSERT", "ASSERT_NOT", "GROUPREF", "GROUPREF_EXISTS"):
            continue
        else:
            raise ValueError(f"unsupported regex construct {name}")


def _char_from_class(items: Any) -> str:
    negate = any(str(op) == "NEGATE" for op, _ in items)
    if negate:
        for candidate in "a1Ax_-":
            if not _class_contains(items, candidate):
                return candidate
        return "~"
    for op, arg in items:
        name = str(op)
        if name == "LITERAL":
            return chr(arg)
        if name == "RANGE":
            low, high = arg
            for preferred in ("a", "A", "1"):
                if low <= ord(preferred) <= high:
                    return preferred
            return chr(low)
        if name == "CATEGORY":
            return _char_for_category(str(arg))
    return "a"


def _class_contains(items: Any, char: str) -> bool:
    code = ord(char)
    for op, arg in items:
        name = str(op)
        if name == "LITERAL" and arg == code:
            return True
        if name == "RANGE" and arg[0] <= code <= arg[1]:
            return True
        if name == "CATEGORY":
            cat = str(arg)
            if "DIGIT" in cat and "NOT" not in cat and char.isdigit():
                return True
            if "WORD" in cat and "NOT" not in cat and (char.isalnum() or char == "_"):
                return True
    return False


def _char_for_category(category: str) -> str:
    if "NOT_DIGIT" in category:
        return "a"
    if "DIGIT" in category:
        return "1"
    if "NOT_WORD" in category:
        return "-"
    if "NOT_SPACE" in category or "WORD" in category:
        return "a"
    if "SPACE" in category:
        return " "
    return "a"


# --------------------------------------------------------------------------- public


def example_for_schema(
    schema: Any, *, field_name: str | None = None, include_read_only: bool = False
) -> Any:
    """Return a realistic example value that validates against ``schema``.

    Args:
        schema: A (dereferenced) JSON Schema / OpenAPI schema object.
        field_name: Name of the field or parameter, used for realistic values
            (``email`` -> ``kitten@example.com``, ``page`` -> ``1``).
        include_read_only: Include ``readOnly`` properties (response examples).
            Request examples leave them out.

    Returns:
        A JSON-compatible value. ``None`` when no value can be produced (for
        example a schema that is only a circular-reference marker).
    """
    value = _Generator(include_read_only=include_read_only).value(schema, field_name, 0)
    return None if value is UNSET else value


__all__ = ["UNSET", "discriminator_choice", "example_for_schema", "name_tokens"]
