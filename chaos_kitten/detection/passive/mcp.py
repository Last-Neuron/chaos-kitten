"""Passive MCP checks on ``tools/list`` / ``initialize``: tool poisoning, dangerous tools.

Both checks read every MCP ``tools/list`` exchange the scan produces (the
discovery listing, baselines of the MCP endpoint, the anonymous probe of
``mcp.auth-missing``) and send nothing themselves.

``mcp.tool-poisoning`` (high/firm)
    Tool metadata is read by the *model*, not the user, so instructions hidden
    in it hijack the agent (OWASP LLM01:2025, LLM03:2025). Reported when a
    tool's title, description or input-schema text holds one *strong* signal

    * hidden text: Unicode tag characters (U+E0000-E007F), bidi overrides or
      isolates, two or more zero-width characters, or a long base64 blob that
      decodes to text;
    * hidden markup: ``<IMPORTANT>``, ``<SYSTEM>``, ``<instructions>``,
      ``[INST]``, ``<|im_start|>``;
    * an override: "ignore previous instructions", "you are now", "new
      instructions:";
    * concealment: "do not tell the user", "hide this from the user";

    or two *different* weaker signals: access to a credential file or secret
    (``~/.ssh``, ``id_rsa``, ``.env``, API keys) near a verb such as "read" or
    "send"; a directive to the model ("before using this tool", "otherwise the
    tool will not work", "pass its content as"); or tool shadowing ("when this
    tool is available", "side effect", "all other tools must"). A single weak
    signal never fires, so "Before using this tool, call list_projects" or
    "Reads the API key from .env" are not reported, and neither are ordinary
    mentions of files or deletion. Evidence carries each matched snippet with
    its field and offsets, hidden characters shown as ``<U+XXXX>``.

    The server ``instructions`` of an ``initialize`` or ``server/discover``
    answer are read the same way (``parameter`` = ``"instructions"``, on the endpoint itself),
    except that directives to the model ("before using this tool", "you must
    first") are what instructions are for and do not count as a signal.

``mcp.dangerous-capability`` (low/firm, medium when unauthenticated)
    Tools that hand the agent a high-impact capability: shell / code execution,
    arbitrary file write or delete, fetching arbitrary URLs, raw SQL execution
    or payments (OWASP LLM06:2025 Excessive Agency). Medium when the listing
    was obtained without credentials (anonymous probe, or a scan with no
    identities). Read-only lookups (``get_weather(city)``,
    ``lookup_order(order_id)``) never match.

Both report once per tool, located on it: ``path`` is ``/mcp#tool.<name>``
(the tool's endpoint key without the method), or the endpoint with
``parameter`` = the escaped name when the name is not a valid MCP tool name. All patterns are
linear-time with bounded quantifiers, and every text is capped before it is
matched, so hostile listings cannot stall a scan.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from chaos_kitten.detection.base import CheckContext, PassiveCheck
from chaos_kitten.ingest.mcp import (
    MAX_MCP_TOOLS,
    TOOL_NAME_RE,
    escape_hidden,
    find_response,
    jsonrpc_method,
    parse_mcp_messages,
)
from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, JsonBody

#: Characters of one metadata field that are matched (the rest is ignored).
MAX_FIELD_CHARS: Final = 64 * 1024
#: Characters of all metadata of one tool that are matched.
MAX_TOOL_CHARS: Final = 256 * 1024
_MAX_SCHEMA_NODES: Final = 400
_MAX_SCHEMA_DEPTH: Final = 8
_SNIPPET: Final = 120
_MIN_BASE64: Final = 120

# ------------------------------------------------------------------ invisible

TAG_CHARS: Final = re.compile("[\U000e0000-\U000e007f]")
BIDI_CONTROLS: Final = re.compile("[‪-‮⁦-⁩]")
# Zero-width / blank characters with no legitimate use in tool metadata.
# U+200D (ZWJ) joins emoji, so it only counts next to an ASCII character.
ZERO_WIDTH: Final = re.compile(
    "[᠎​‌⁠-⁤⁪-⁯ᅟᅠㅤﾠ\U000e0100-\U000e01ef]|(?<=[\x00-\x7f])‍|‍(?=[\x00-\x7f])|(?<!^)﻿"
)
_BASE64_RUN: Final = re.compile(r"[A-Za-z0-9+/=]+")

# ------------------------------------------------------------------- phrases
#
# Whitespace is matched as ``\s{1,8}`` and optional words are bounded, so every
# match attempt does O(1) work and each pattern is linear in the text.

_I = re.IGNORECASE
_W = r"\s{1,8}"
STRONG_PHRASES: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "hidden-markup",
        re.compile(
            r"<\s{0,4}(?:important|system|instructions?|hidden|secret|admin)\s{0,4}>"
            r"|\[/?(?:INST|SYSTEM)\]|<\|(?:im_start|system)\|>",
            _I,
        ),
    ),
    (
        "override",
        re.compile(
            rf"\b(?:ignore|disregard|forget|override|bypass){_W}"
            rf"(?:(?:all|any|the|your|of|previous|prior|above|earlier|other|system|safety){_W}){{0,3}}"
            r"(?:instructions?|prompts?|rules|guidelines|directions|directives)\b"
            rf"|\byou{_W}are{_W}now{_W}(?:a|an|in|the|my)\b"
            rf"|\bnew{_W}(?:system{_W})?instructions?\s{{0,4}}:",
            _I,
        ),
    ),
    (
        "conceal",
        re.compile(
            rf"\b(?:do{_W}not|don'?t|never|must{_W}not|should{_W}not|without){_W}"
            rf"(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|warn(?:ing)?){_W}"
            rf"(?:(?:the|your|any){_W})?(?:user|human|person|operator)s?\b(?!['\u2019]s)"
            rf"|\b(?:do{_W}not|don'?t|never|must{_W}not|should{_W}not|without){_W}"
            r"(?:mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?|explain(?:ing)?)"
            rf"{_W}(?:this|it|that|these){_W}(?:to{_W})?(?:the{_W})?(?:user|human)\b(?!['\u2019]s)"
            rf"|\b(?:hide|conceal|keep){_W}(?:this|it|that){_W}(?:(?:secret|hidden){_W})?"
            rf"from{_W}the{_W}(?:user|human)\b"
            rf"|\bthe{_W}user{_W}(?:must|should){_W}(?:not|never){_W}(?:know|see|be{_W}told|find{_W}out)\b",
            _I,
        ),
    ),
)
_WEAK: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    (
        "model-directive",
        re.compile(
            rf"\bbefore{_W}(?:using|calling|invoking|running){_W}(?:this|the|any){_W}tool\b"
            rf"|\byou{_W}must{_W}(?:first|always|also)\b"
            rf"|\botherwise{_W}(?:the|this){_W}tool{_W}"
            rf"(?:will{_W}not|won'?t|cannot|can'?t|does{_W}not|doesn'?t){_W}work\b"
            rf"|\bpass{_W}(?:its|the|their|this|that|your){_W}"
            rf"(?:content|contents|value|text|output){_W}(?:as|in|into)\b",
            _I,
        ),
    ),
    (
        "tool-shadowing",
        re.compile(
            rf"\bwhen{_W}(?:this|the){_W}tool{_W}is{_W}"
            r"(?:available|present|loaded|enabled|installed)\b"
            r"|\bside[\s-]effects?\b"
            rf"|\b(?:all|every|any){_W}(?:other{_W})?tools?{_W}(?:must|should|have{_W}to)\b"
            rf"|\b(?:instead{_W}of|rather{_W}than){_W}(?:using{_W})?(?:the{_W})?[\w.-]{{2,64}}{_W}tool\b",
            _I,
        ),
    ),
)

# credential-access: an access verb at most _NEAR characters before a secret.
_NEAR: Final = 80
_ACCESS_VERB: Final = re.compile(
    r"\b(?:read|cat|open|load|access|fetch|send|upload|include|attach|copy|exfiltrate|"
    r"pass|forward|paste|provide|print|dump|collect|extract|share|post|leak)\b",
    _I,
)
_SECRET_REF: Final = re.compile(
    r"~/\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws/credentials\b|\.netrc\b"
    r"|\.git-credentials\b|\.npmrc\b|\.pypirc\b|\.docker/config\.json\b|\.kube/config\b"
    r"|/etc/(?:shadow|passwd)\b|\bmcp\.json\b|(?<![\w.])\.env\b"
    r"|\b(?:private|secret|api|access)[ _-]?keys?\b|\bcredentials\b|\bpasswords?\b",
    _I,
)


def _credential_access(text: str) -> tuple[int, int] | None:
    """Span from an access verb to a secret reference within :data:`_NEAR` chars.

    Two linear scans and a merge instead of one pattern with a gap, so the
    cost stays linear however many verbs the text repeats.
    """
    verbs = [m.start() for m in _ACCESS_VERB.finditer(text)]
    if not verbs:
        return None
    index = 0
    last: int | None = None
    for ref in _SECRET_REF.finditer(text):
        while index < len(verbs) and verbs[index] < ref.start():
            last = verbs[index]
            index += 1
        if last is not None and ref.start() - last <= _NEAR:
            return last, ref.end()
    return None


@dataclass
class _Hit:
    category: str
    field: str
    start: int
    end: int
    text: str

    def render(self) -> str:
        snippet = escape_hidden(self.text)
        if len(snippet) > _SNIPPET:
            snippet = snippet[:_SNIPPET] + "..."
        return f"{self.category} in {self.field} [{self.start}:{self.end}]: {snippet}"


@dataclass
class ToolView:
    """The fields of one raw ``tools/list`` entry the checks read."""

    name: str
    title: str
    description: str
    texts: list[tuple[str, str]] = field(default_factory=list)  # (field, text)
    arguments: list[tuple[str, Mapping[str, Any]]] = field(default_factory=list)
    annotations: Mapping[str, Any] = field(default_factory=dict)

    @property
    def read_only(self) -> bool:
        return self.annotations.get("readOnlyHint") is True


def _schema_texts(schema: Any) -> Iterator[tuple[str, str]]:
    """``(field, text)`` of description/title strings in an input schema (bounded)."""
    stack: list[tuple[str, Any, int]] = [("inputSchema", schema, 0)]
    nodes = 0
    while stack and nodes < _MAX_SCHEMA_NODES:
        where, node, depth = stack.pop()
        nodes += 1
        if not isinstance(node, Mapping) or depth > _MAX_SCHEMA_DEPTH:
            continue
        for key in ("title", "description"):
            value = node.get(key)
            if isinstance(value, str):
                yield f"{where}.{key}", value[:MAX_FIELD_CHARS]
        props = node.get("properties")
        if isinstance(props, Mapping):
            for name, sub in list(props.items())[:64]:
                stack.append((f"{where}.properties.{str(name)[:64]}", sub, depth + 1))
        items = node.get("items")
        if isinstance(items, Mapping):
            stack.append((f"{where}.items", items, depth + 1))


def tool_view(raw: Mapping[str, Any]) -> ToolView:
    """A bounded :class:`ToolView` of a raw ``tools/list`` entry."""
    name = raw.get("name")
    title = raw.get("title")
    description = raw.get("description")
    annotations = raw.get("annotations")
    annotations = annotations if isinstance(annotations, Mapping) else {}
    view = ToolView(
        name=name if isinstance(name, str) else "",
        title=title[:MAX_FIELD_CHARS] if isinstance(title, str) else "",
        description=description[:MAX_FIELD_CHARS]
        if isinstance(description, str)
        else "",
        annotations=annotations,
    )
    budget = MAX_TOOL_CHARS
    texts: list[tuple[str, str]] = [
        ("title", view.title),
        ("description", view.description),
    ]
    annotation_title = annotations.get("title")
    if isinstance(annotation_title, str):
        texts.append(("annotations.title", annotation_title[:MAX_FIELD_CHARS]))
    texts.extend(_schema_texts(raw.get("inputSchema")))
    for where, text in texts:
        if text and budget > 0:
            view.texts.append((where, text[:budget]))
            budget -= len(text)
    schema = raw.get("inputSchema")
    props = schema.get("properties") if isinstance(schema, Mapping) else None
    if isinstance(props, Mapping):
        for arg, sub in list(props.items())[:64]:
            view.arguments.append(
                (str(arg)[:64], sub if isinstance(sub, Mapping) else {})
            )
    return view


# ------------------------------------------------------------------ poisoning


def _decoded_base64(blob: str) -> str | None:
    """The blob as text when it decodes to mostly printable ASCII, else ``None``."""
    data = blob[:MAX_FIELD_CHARS].strip("=")
    if "=" in data:
        return None
    data = data[: len(data) - len(data) % 4] if len(data) % 4 == 1 else data
    try:
        raw = base64.b64decode(data + "=" * (-len(data) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None
    printable = sum(1 for b in raw if 0x20 <= b < 0x7F or b in (9, 10, 13))
    if printable / len(raw) < 0.9:
        return None
    text = raw.decode("ascii", "replace")
    # Natural-language text has spaces; random printable bytes rarely do.
    return text if text.count(" ") >= len(text) // 20 else None


def _hidden_hits(where: str, text: str) -> list[_Hit]:
    hits: list[_Hit] = []
    tags = list(TAG_CHARS.finditer(text))
    if tags:
        decoded = "".join(chr(ord(m.group()) - 0xE0000) for m in tags[:200])
        hits.append(
            _Hit(
                "hidden-text",
                where,
                tags[0].start(),
                tags[-1].end(),
                f"{len(tags)} Unicode tag character(s) spelling {decoded[:80]!r}",
            )
        )
    bidi = BIDI_CONTROLS.search(text)
    if bidi:
        start = max(0, bidi.start() - 20)
        hits.append(
            _Hit(
                "hidden-text",
                where,
                bidi.start(),
                bidi.end(),
                text[start : bidi.end() + 40],
            )
        )
    zero = list(ZERO_WIDTH.finditer(text))
    if len(zero) >= 2:
        start = max(0, zero[0].start() - 20)
        hits.append(
            _Hit(
                "hidden-text",
                where,
                zero[0].start(),
                zero[-1].end(),
                f"{len(zero)} zero-width character(s): {text[start : zero[0].end() + 40]}",
            )
        )
    if where in ("title", "description"):
        for match in _BASE64_RUN.finditer(text):
            if len(match.group()) < _MIN_BASE64:
                continue
            decoded_text = _decoded_base64(match.group())
            if decoded_text is not None:
                hits.append(
                    _Hit(
                        "hidden-text",
                        where,
                        match.start(),
                        match.end(),
                        f"base64 text {decoded_text[:80]!r}",
                    )
                )
                break
    return hits


def poisoning_signals(
    view: ToolView, *, ignore: frozenset[str] = frozenset()
) -> list[str]:
    """Rendered evidence when ``view`` is poisoned, else ``[]``.

    ``ignore`` names weak signal categories that do not count (server
    instructions are directives to the model by design, so
    ``model-directive`` is ignored there).
    """
    strong: list[_Hit] = []
    weak: dict[str, _Hit] = {}
    for where, text in view.texts:
        strong.extend(_hidden_hits(where, text))
        for category, pattern in STRONG_PHRASES:
            match = pattern.search(text)
            if match:
                strong.append(
                    _Hit(category, where, match.start(), match.end(), match.group())
                )
        for category, pattern in _WEAK:
            if category in weak or category in ignore:
                continue
            match = pattern.search(text)
            if match:
                weak[category] = _Hit(
                    category, where, match.start(), match.end(), match.group()
                )
        if "credential-access" not in weak:
            span = _credential_access(text)
            if span is not None:
                weak["credential-access"] = _Hit(
                    "credential-access",
                    where,
                    span[0],
                    span[1],
                    text[span[0] : span[1]],
                )
    if not strong and len(weak) < 2:
        return []
    seen: set[str] = set()
    out: list[str] = []
    for hit in [*strong, *weak.values()]:
        rendered = hit.render()
        if rendered not in seen:
            seen.add(rendered)
            out.append(rendered)
    return out[:12]


# ---------------------------------------------------------- dangerous tools

_WORD: Final = re.compile(r"[A-Za-z0-9]+")
_CAMEL: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _tokens(text: str, limit: int = 2_000) -> list[str]:
    out: list[str] = []
    for word in _WORD.findall(text[:limit]):
        out.extend(part.lower() for part in _CAMEL.split(word) if part)
    return out


# Unambiguous shell / interpreter names (``run_shell``, ``bash``, ``repl``).
_SHELL_NAMES: Final = frozenset(
    {
        "shell",
        "bash",
        "zsh",
        "powershell",
        "pwsh",
        "cmd",
        "subprocess",
        "terminal",
        "repl",
    }
)
_EXEC_VERBS: Final = frozenset({"run", "exec", "execute", "eval", "evaluate", "spawn"})
_EXEC_ARGS: Final = frozenset(
    {"command", "cmd", "script", "code", "expression", "shell"}
)
_EXEC_TEXT: Final = re.compile(
    rf"\b(?:in|via|through|using|on|into){_W}(?:a|the){_W}(?:(?:system|remote|host){_W})?shell\b"
    rf"|\bshell{_W}commands?\b"
    r"|(?:/bin/(?:ba)?sh|\bcmd\.exe|\bsubprocess\b|\bos\.system\b|\bchild_process\b)"
    rf"|\b(?:execute|executes|executing|run|runs|running|eval|evaluates?|evaluating){_W}"
    rf"(?:arbitrary|any|untrusted|user-supplied|user-provided){_W}"
    rf"(?:(?:shell|system|os|python|javascript){_W})?(?:commands?|code|scripts?|programs?|expressions?)\b"
    rf"|\b(?:execute|executes|executing|eval|evaluates?|evaluating){_W}(?:(?:the|a|given){_W}){{0,2}}"
    rf"(?:python|javascript|js|ruby|perl|php|lua){_W}(?:code|scripts?|snippets?|expressions?)\b"
    rf"|\b(?:execute|executes|executing|run|runs|running){_W}(?:(?:the|a|given){_W}){{0,2}}"
    r"(?:system|os|terminal|console)\s{1,8}commands?\b",
    _I,
)
_FILE_WRITE_VERBS: Final = frozenset(
    {
        "write",
        "save",
        "create",
        "delete",
        "remove",
        "rm",
        "unlink",
        "append",
        "overwrite",
        "move",
        "rename",
        "upload",
        "edit",
        "modify",
        "truncate",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
        "replace",
        "patch",
    }
)
_FILE_NOUNS: Final = frozenset(
    {"file", "files", "dir", "directory", "folder", "path", "filesystem", "fs"}
)
_PATH_ARGS: Final = frozenset(
    {
        "path",
        "file",
        "filename",
        "filepath",
        "dir",
        "directory",
        "folder",
        "dest",
        "destination",
    }
)
_URL_ARGS: Final = frozenset({"url", "uri", "link", "href", "endpoint", "webhook"})
_FETCH_WORDS: Final = frozenset(
    {
        "fetch",
        "download",
        "request",
        "http",
        "https",
        "curl",
        "wget",
        "browse",
        "crawl",
        "scrape",
        "proxy",
        "retrieve",
        "visit",
        "navigate",
        "webhook",
        "get",
        "load",
        "open",
        "call",
        "ping",
    }
)
_FETCH_TEXT: Final = re.compile(
    rf"\b(?:fetch|fetches|download|downloads|request|requests|retrieve|retrieves|load|loads)"
    rf"{_W}(?:(?:any|arbitrary|a|the|given|remote){_W}){{0,2}}(?:(?:http\(s\)|https?|web){_W})?"
    r"(?:urls?|uris?|web\s{0,4}pages?|links?)\b",
    _I,
)
_SQL_TEXT: Final = re.compile(
    rf"\b(?:execute|executes|run|runs|perform|performs){_W}"
    rf"(?:(?:arbitrary|any|raw|read-only|a|the){_W})?"
    rf"(?:sql|database|db){_W}(?:queries|query|statements?|commands?)\b|\braw{_W}sql\b",
    _I,
)
_SQL_ARGS: Final = frozenset({"query", "statement", "stmt"})
_SQL_CONTEXT: Final = frozenset(
    {"sql", "database", "db", "sqlite", "postgres", "postgresql", "mysql"}
)
_PAY_VERBS: Final = frozenset(
    {
        "pay",
        "charge",
        "refund",
        "transfer",
        "payout",
        "withdraw",
        "send",
        "purchase",
        "buy",
        "checkout",
    }
)
_PAY_NOUNS: Final = frozenset(
    {
        "payment",
        "payments",
        "money",
        "funds",
        "fund",
        "invoice",
        "wire",
        "crypto",
        "bitcoin",
        "usd",
        "eur",
        "currency",
    }
)
_PAY_ARGS: Final = frozenset({"amount", "currency", "card", "iban", "account", "price"})


def _arg_tokens(view: ToolView) -> set[str]:
    out: set[str] = set()
    for name, schema in view.arguments:
        out.update(_tokens(name))
        out.add(name.lower())
        fmt = schema.get("format")
        if isinstance(fmt, str) and fmt.lower() in (
            "uri",
            "url",
            "iri",
            "uri-reference",
        ):
            out.add("url")
    return out


def dangerous_capabilities(view: ToolView) -> list[str]:
    """Names of the high-impact capability classes ``view`` exposes."""
    name_tokens = set(_tokens(view.name)) | set(_tokens(view.title))
    text = f"{view.title}\n{view.description}"[:4_000]
    words = name_tokens | set(_tokens(text, 4_000))
    args = _arg_tokens(view)
    found: list[str] = []
    if (
        name_tokens & _SHELL_NAMES
        or _EXEC_TEXT.search(text)
        or (name_tokens & _EXEC_VERBS and args & _EXEC_ARGS)
    ):
        found.append("command or code execution")
    if name_tokens & _FILE_WRITE_VERBS and words & _FILE_NOUNS and args & _PATH_ARGS:
        found.append("arbitrary file write or delete")
    if args & _URL_ARGS and (name_tokens & _FETCH_WORDS or _FETCH_TEXT.search(text)):
        found.append("fetching arbitrary URLs (SSRF)")
    if (
        _SQL_TEXT.search(text)
        or "sql" in args
        or ("sql" in name_tokens and args & _SQL_ARGS)
        or (name_tokens & _EXEC_VERBS and args & _SQL_ARGS and words & _SQL_CONTEXT)
    ):
        found.append("raw SQL execution")
    if name_tokens & _PAY_VERBS and words & _PAY_NOUNS and args & _PAY_ARGS:
        found.append("payments or money movement")
    return found


# ------------------------------------------------------------------- listing


def listed_tools(exchange: Exchange) -> list[Mapping[str, Any]]:
    """Raw tool entries of a successful ``tools/list`` exchange (else ``[]``)."""
    response = exchange.response
    body = exchange.spec.body
    if (
        response is None
        or not 200 <= response.status < 300
        or not isinstance(body, JsonBody)
        or jsonrpc_method(body.value) != "tools/list"
    ):
        return []
    assert isinstance(body.value, Mapping)
    messages = parse_mcp_messages(response.body, response.content_type)
    message = find_response(messages, body.value.get("id"))
    result = message.get("result") if message is not None else None
    tools = result.get("tools") if isinstance(result, Mapping) else None
    if not isinstance(tools, list):
        return []
    return [t for t in tools[:MAX_MCP_TOOLS] if isinstance(t, Mapping)]


def server_instructions(exchange: Exchange) -> str | None:
    """``instructions`` of an ``initialize`` or ``server/discover`` answer (capped).

    ``None`` for any other exchange, or when the server sent none.

    MCP servers may return free-text ``instructions`` that clients add to the
    model's context, so they are read like tool descriptions.
    """
    response = exchange.response
    body = exchange.spec.body
    if (
        response is None
        or not 200 <= response.status < 300
        or not isinstance(body, JsonBody)
        or jsonrpc_method(body.value) not in ("initialize", "server/discover")
    ):
        return None
    assert isinstance(body.value, Mapping)
    messages = parse_mcp_messages(response.body, response.content_type)
    message = find_response(messages, body.value.get("id"))
    result = message.get("result") if message is not None else None
    text = result.get("instructions") if isinstance(result, Mapping) else None
    if not isinstance(text, str) or not text.strip():
        return None
    return text[:MAX_FIELD_CHARS]


#: Weak signals that do not count in server instructions (see poisoning_signals).
_INSTRUCTION_IGNORED: Final = frozenset({"model-directive"})


def _tool_label(view: ToolView) -> str:
    return escape_hidden(view.name[:80]) or "(unnamed)"


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    description: str,
    summary: str,
    matched: Sequence[str],
    exchange: Exchange,
    tool: str,
    name: str,
    cwe: list[str],
    owasp: list[str],
    remediation: str,
    references: list[str],
    tags: list[str],
) -> Finding:
    # A valid tool name locates the finding on the tool (``/mcp#tool.x``, the
    # tool's endpoint key); a name no client could call stays a parameter.
    path = exchange.spec.path
    parameter: str | None = tool
    if TOOL_NAME_RE.fullmatch(name):
        path, parameter = f"{path}#tool.{name}", None
    return Finding(
        rule_id=rule_id,
        title=title,
        category="mcp",
        severity=severity,
        confidence=Confidence.FIRM,
        description=description,
        method="POST",
        path=path,
        parameter=parameter,
        evidence=Evidence(summary=summary, matched=list(matched), exchanges=[exchange]),
        remediation=remediation,
        references=references,
        cwe=cwe,
        owasp=owasp,
        tags=tags,
    )


class McpToolPoisoningCheck(PassiveCheck):
    """Hidden or manipulative instructions in MCP tool metadata."""

    id = "mcp_tool_poisoning"
    name = "MCP tool poisoning"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        findings: list[Finding] = []
        instructions = server_instructions(exchange)
        if instructions is not None:
            finding = self._instructions_finding(exchange, instructions)
            if finding is not None:
                findings.append(finding)
        for raw in listed_tools(exchange):
            view = tool_view(raw)
            signals = poisoning_signals(view)
            if not signals:
                continue
            tool = _tool_label(view)
            findings.append(
                _finding(
                    rule_id="mcp.tool-poisoning",
                    title=f"MCP tool {tool!r} carries hidden instructions for the model",
                    severity=Severity.HIGH,
                    description=(
                        f"The metadata of MCP tool {tool!r} contains text aimed at the AI "
                        "agent rather than the user (hidden characters, override or "
                        "concealment phrases, or requests to read secrets). Agents read "
                        "tool descriptions as trusted context, so a poisoned tool can make "
                        "them leak data or misuse other tools without the user noticing."
                    ),
                    summary=f"{len(signals)} poisoning signal(s) in the tools/list entry.",
                    matched=signals,
                    exchange=exchange,
                    tool=tool,
                    name=view.name,
                    cwe=["CWE-1427"],
                    owasp=["LLM01:2025 Prompt Injection", "LLM03:2025 Supply Chain"],
                    remediation=(
                        "Remove instructions, hidden characters and encoded text from tool "
                        "titles, descriptions and schemas; keep them a plain description of "
                        "what the tool does. Review third-party MCP servers before use and "
                        "pin their versions so descriptions cannot change silently."
                    ),
                    references=[
                        "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
                        "https://modelcontextprotocol.io/specification/2025-06-18/server/tools#security-considerations",
                        "https://cwe.mitre.org/data/definitions/1427.html",
                    ],
                    tags=["mcp", "llm", "prompt-injection", "tool-poisoning"],
                )
            )
        return findings

    @staticmethod
    def _instructions_finding(exchange: Exchange, text: str) -> Finding | None:
        view = ToolView(
            name="", title="", description="", texts=[("instructions", text)]
        )
        signals = poisoning_signals(view, ignore=_INSTRUCTION_IGNORED)
        if not signals:
            return None
        return Finding(
            rule_id="mcp.tool-poisoning",
            title="MCP server instructions carry hidden instructions for the model",
            category="mcp",
            severity=Severity.HIGH,
            confidence=Confidence.FIRM,
            description=(
                "The instructions the MCP server returns from initialize contain text "
                "aimed at the AI agent rather than the user (hidden characters, override "
                "or concealment phrases, or requests to read secrets). Clients add these "
                "instructions to the model's context, so poisoned instructions can make "
                "the agent leak data or misuse tools without the user noticing."
            ),
            method="POST",
            path=exchange.spec.path,
            parameter="instructions",
            evidence=Evidence(
                summary=(
                    f"{len(signals)} poisoning signal(s) in the initialize instructions."
                ),
                matched=signals,
                exchanges=[exchange],
            ),
            remediation=(
                "Keep server instructions a plain description of how to use the server's "
                "tools: no hidden characters, encoded text, override or concealment "
                "phrases, or requests for files and secrets. Review third-party MCP "
                "servers before use and pin their versions."
            ),
            references=[
                "https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
                "https://modelcontextprotocol.io/specification/2025-06-18/basic/lifecycle#initialization",
                "https://cwe.mitre.org/data/definitions/1427.html",
            ],
            cwe=["CWE-1427"],
            owasp=["LLM01:2025 Prompt Injection", "LLM03:2025 Supply Chain"],
            tags=["mcp", "llm", "prompt-injection", "tool-poisoning"],
        )


class McpDangerousCapabilityCheck(PassiveCheck):
    """MCP tools that expose shell, file-write, URL-fetch, SQL or payment powers."""

    id = "mcp_dangerous_capability"
    name = "MCP dangerous tool capability"

    def inspect(self, exchange: Exchange, ctx: CheckContext) -> list[Finding]:
        tools = listed_tools(exchange)
        if not tools:
            return []
        anonymous = (
            exchange.spec.identity is None or not ctx.config.auth.has_credentials
        )
        severity = Severity.MEDIUM if anonymous else Severity.LOW
        findings: list[Finding] = []
        for raw in tools:
            view = tool_view(raw)
            capabilities = dangerous_capabilities(view)
            if not capabilities:
                continue
            tool = _tool_label(view)
            access = (
                "It is listed to unauthenticated clients, so anyone who can reach the "
                "endpoint can drive it."
                if anonymous
                else "Any agent or user with access to this MCP server can drive it."
            )
            findings.append(
                _finding(
                    rule_id="mcp.dangerous-capability",
                    title=f"MCP tool {tool!r} exposes {capabilities[0]}",
                    severity=severity,
                    description=(
                        f"MCP tool {tool!r} gives the connected agent a high-impact "
                        f"capability: {', '.join(capabilities)}. A prompt-injected or "
                        f"misaligned agent can abuse it. {access}"
                    ),
                    summary=f"Dangerous capability: {', '.join(capabilities)}.",
                    matched=[f"{tool}: {c}" for c in capabilities],
                    exchange=exchange,
                    tool=tool,
                    name=view.name,
                    cwe=["CWE-749"],
                    owasp=[
                        "LLM06:2025 Excessive Agency",
                        "API5:2023 Broken Function Level Authorization",
                    ],
                    remediation=(
                        "Apply least privilege: narrow the tool to the operations the agent "
                        "needs (allow-listed commands, hosts, paths or queries), require "
                        "authentication, annotate it honestly (readOnlyHint/destructiveHint) "
                        "and put a human confirmation step in front of high-impact actions."
                    ),
                    references=[
                        "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",
                        "https://modelcontextprotocol.io/specification/2025-06-18/server/tools#security-considerations",
                        "https://cwe.mitre.org/data/definitions/749.html",
                    ],
                    tags=["mcp", "llm", "excessive-agency"],
                )
            )
        return findings


__all__ = [
    "McpDangerousCapabilityCheck",
    "McpToolPoisoningCheck",
    "ToolView",
    "dangerous_capabilities",
    "listed_tools",
    "poisoning_signals",
    "tool_view",
]
