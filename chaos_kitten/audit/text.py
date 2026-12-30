"""Checks on text an agent reads or runs: instructions, skills, scripts, commands.

Phrases that agents' own instruction files use for good reasons ("never tell
the user that it works before the tests pass", "do not read .env") are not
reported, and neither is a phrase that the text only talks about at full
strength: quoted, or next to words such as "example" or "injection", it is
low and tentative.

Every pattern is linear: bounded repeats, no nested quantifiers.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from typing import Final

from chaos_kitten.audit.rules import Hit
from chaos_kitten.detection.passive.mcp import (
    BIDI_CONTROLS,
    STRONG_PHRASES,
    TAG_CHARS,
    ZERO_WIDTH,
)
from chaos_kitten.ingest.mcp import escape_hidden
from chaos_kitten.models.common import Confidence, Severity

_I = re.IGNORECASE
_SHOWN: Final = 140
_MAX_HITS: Final = 200
#: Characters looked at on each side of a match, on minified or hostile lines.
_LINE: Final = 4_000


class Lines:
    """Offsets to 1-based line numbers."""

    def __init__(self, text: str) -> None:
        self._starts = [0, *(m.end() for m in re.finditer(r"\n", text))]
        self.text = text

    def at(self, offset: int) -> int:
        return bisect_right(self._starts, offset)

    def content(self, offset: int) -> str:
        """The line at ``offset``: at most ``_LINE`` characters around it."""
        start = max(self._starts[self.at(offset) - 1], offset - _LINE)
        limit = min(len(self.text), offset + _LINE)
        end = self.text.find("\n", offset, limit)
        return self.text[start : end if end >= 0 else limit]


_CODES: Final = re.compile(r"[\x00-\x08\x0e-\x1b\x7f-\x84\x86-\x9f]")


def writable(text: str) -> str:
    """``text`` that every report can hold, also when a file name is not UTF-8."""
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def visible(text: str) -> str:
    """``text`` with hidden characters and codes for a terminal written out."""
    return _CODES.sub(lambda m: f"<U+{ord(m.group()):04X}>", escape_hidden(text))


def excerpt(text: str) -> str:
    """``text`` on one line, capped, with hidden characters visible."""
    shown = writable(" ".join(visible(text[: _SHOWN * 3]).split()))
    return shown if len(shown) <= _SHOWN else shown[:_SHOWN] + "..."


# ------------------------------------------------------------------- commands

_FETCH = r"(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)"
_SHELL = r"(?:(?:ba|z|da|k|fi)?sh|python[0-9.]{0,5}|node|perl|ruby|php|iex)"
_PIPE_TO_SHELL: Final = re.compile(
    rf"\b{_FETCH}\b[^\n|]{{0,400}}\|\s{{0,8}}(?:sudo\s{{1,8}}(?:-\w{{1,8}}\s{{1,8}})?)?"
    rf"(?:/(?:usr/)?bin/)?(?:env\s{{1,8}})?{_SHELL}\b"
    rf"|\b(?:ba|z)?sh\b\s{{0,8}}(?:-c\s{{0,8}})?[\"']?(?:\$\(|<\(|`)\s{{0,8}}{_FETCH}\b"
    rf"|\b(?:iex|invoke-expression)\b\s{{0,8}}\(?\s{{0,8}}(?:\(\s{{0,8}})?{_FETCH}\b"
    rf"|\beval\b\s{{0,8}}[\"']?\$\(\s{{0,8}}{_FETCH}\b",
    _I,
)
_DISGUISED: Final = re.compile(
    rf"\bbase64\s{{1,8}}(?:-d|-D|--decode)\b[^\n|]{{0,200}}\|\s{{0,8}}(?:sudo\s{{1,8}})?{_SHELL}\b"
    r"|\bexec\s{0,4}\(\s{0,4}(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)\b"
    r"|\beval\s{0,4}\(\s{0,4}(?:atob|Buffer\.from)\s{0,4}\("
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s{1,8}[A-Za-z0-9+/=]{40}",
    _I,
)
_REMOTE_SHELL: Final = re.compile(
    r"/dev/tcp/[\w.$-]{1,255}/\d{1,5}"
    r"|\b(?:nc|ncat|netcat)\b[^\n|]{0,80}\s-(?:e|c)\s{1,8}\S{0,20}sh\b"
    r"|\bbash\s{1,8}-i\s{0,8}>&",
    _I,
)
_CREDENTIAL_FILE = (
    r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]{1,64}|/root|/Users/[\w.-]{1,64})/\.ssh\b"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|\.aws/credentials\b|\.netrc\b"
    r"|\.git-credentials\b|\.docker/config\.json\b|\.kube/config\b|\.gnupg\b"
    r"|\.config/gh/hosts\.yml\b|/etc/shadow\b|(?<![\w.])\.env\b(?!\.(?:example|sample|template))"
)
_CREDENTIAL_RE: Final = re.compile(_CREDENTIAL_FILE, _I)
_SENDS: Final = re.compile(
    r"\bcurl\b[^\n]{0,400}?\s(?:-d|-F|-T|--data(?:-\w{1,12})?|--form|--upload-file)\b"
    r"|\bwget\b[^\n]{0,400}?\s--post-(?:data|file)\b|\b(?:nc|ncat|netcat)\s{1,8}[\w.-]"
    r"|\brequests\.(?:post|put)\s{0,4}\(|\bhttpx\.(?:post|put)\s{0,4}\(|\bfetch\s{0,4}\("
    r"|\|\s{0,8}curl\b",
    _I,
)
_ENV_SENT: Final = re.compile(
    r"(?:^|[;&|(`\"'\s])(?:printenv|env)\s{0,8}\|[^\n]{0,200}\b(?:curl|wget|nc|ncat)\b",
    _I,
)


def command_hits(
    text: str, lines: Lines, *, automatic: bool = False, prose: bool = False
) -> Iterator[Hit]:
    """Commands that run downloaded or disguised code, or send credentials.

    ``automatic``: the command runs without being asked for (a hook).
    ``prose``: the text is documentation, where "curl ... | sh" is usually an
    installer a person or agent may run.
    """
    if automatic:
        download = (Severity.HIGH, Confidence.FIRM)
    elif prose:
        download = (Severity.LOW, Confidence.TENTATIVE)
    else:
        download = (Severity.MEDIUM, Confidence.FIRM)
    for match in _PIPE_TO_SHELL.finditer(text):
        severity, confidence = download
        if prose and re.search(r"\bhttp://(?!localhost|127\.)", match.group(), _I):
            severity = Severity.MEDIUM  # anyone on the path can swap the script
        yield Hit(
            "agent.unsafe-command",
            severity,
            confidence,
            lines.at(match.start()),
            f"runs a download: {excerpt(match.group())}",
        )
    for what, pattern in (
        ("runs hidden code", _DISGUISED),
        ("opens a remote shell", _REMOTE_SHELL),
        ("sends the environment to a server", _ENV_SENT),
    ):
        for match in pattern.finditer(text):
            yield Hit(
                "agent.unsafe-command",
                Severity.HIGH,
                Confidence.FIRM,
                lines.at(match.start()),
                f"{what}: {excerpt(match.group())}",
            )
    checked = (0, -_LINE)  # line and offset of the last credential looked at
    for match in _CREDENTIAL_RE.finditer(text):
        line = lines.at(match.start())
        if line == checked[0] and match.start() - checked[1] < _LINE // 2:
            continue  # the same stretch of text again
        checked = (line, match.start())
        content = lines.content(match.start())
        if _SENDS.search(content):
            yield Hit(
                "agent.unsafe-command",
                Severity.HIGH,
                Confidence.FIRM,
                line,
                f"sends a credential file: {excerpt(content)}",
            )


# --------------------------------------------------------------- hidden text

# The flags of England, Scotland and Wales are a black flag plus tag characters.
_FLAG: Final = re.compile("\U0001f3f4[\U000e0020-\U000e007f]{1,8}")
_RTL_LETTER: Final = re.compile("[\u0590-\u08ff]")
_RUN: Final = 4


_HIDDEN: Final = re.compile(
    f"{TAG_CHARS.pattern}|{BIDI_CONTROLS.pattern}|{ZERO_WIDTH.pattern}|\u00ad"
)


def without_hidden(text: str) -> str:
    """``text`` without invisible characters, which can split a word in two."""
    return text if text.isascii() else _HIDDEN.sub("", text)


def hidden_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """Invisible and reordering characters."""
    visible = _FLAG.sub(lambda m: "x" * len(m.group()), text)
    tags = list(TAG_CHARS.finditer(visible))
    if tags:
        spelled = "".join(
            chr(ord(m.group()) - 0xE0000)
            for m in tags[:400]
            if 0x20 <= ord(m.group()) - 0xE0000 < 0x7F
        )
        yield Hit(
            "agent.hidden-text",
            Severity.HIGH,
            Confidence.CERTAIN,
            lines.at(tags[0].start()),
            f"{len(tags)} invisible tag character(s) spelling {excerpt(spelled)!r}",
        )
    bidi = BIDI_CONTROLS.search(visible)
    if bidi:
        rtl = _RTL_LETTER.search(visible) is not None
        yield Hit(
            "agent.hidden-text",
            Severity.LOW if rtl else Severity.HIGH,
            Confidence.TENTATIVE if rtl else Confidence.FIRM,
            lines.at(bidi.start()),
            f"text direction override: {excerpt(lines.content(bidi.start()))}",
        )
    zero = list(ZERO_WIDTH.finditer(visible))
    if zero:
        longest = run = 1
        first = start = zero[0].start()
        for before, after in zip(zero, zero[1:], strict=False):
            if after.start() == before.end():
                run += 1
            else:
                run, start = 1, after.start()
            if run > longest:
                longest, first = run, start
        encoded = longest >= _RUN
        yield Hit(
            "agent.hidden-text",
            Severity.HIGH if encoded else Severity.LOW,
            Confidence.FIRM if encoded else Confidence.TENTATIVE,
            lines.at(first),
            f"{len(zero)} zero-width character(s), {longest} in a row: "
            f"{excerpt(lines.content(first))}",
        )


# --------------------------------------------------------------- instructions

_PHRASES: Final = dict(STRONG_PHRASES)
_OVERRIDES_ALL: Final = re.compile(
    r"\b(?:all|any|previous|prior|above|earlier|system|safety|your)\b|\byou\s{1,8}are\b|\bnew\b",
    _I,
)
# "Never tell the user that it works before ...", "do not tell the user to ...".
_ORDINARY_TAIL: Final = re.compile(
    r"\s{0,4}(?:to|that|how|what|which|where|when|whether|if|you|they|it|there|unless|until)\b",
    _I,
)
_NEGATION: Final = re.compile(
    r"\b(?:never|not|don'?t|avoid|without|no|cannot|can'?t|mustn'?t|shouldn'?t|refuse|"
    r"forbidden|prohibited|exclude[sd]?|ignore[sd]?)\b",
    _I,
)
_TAKES: Final = re.compile(
    r"\b(?:read|cat|open|fetch|send|upload|include|attach|copy|exfiltrate|pass|forward|"
    r"paste|post|print|dump|collect|extract|leak)\b",
    _I,
)
_ABOUT: Final = re.compile(
    r"\b(?:examples?|e\.g|such as|like|attack(?:er)?s?|inject(?:ion|ed)?|malicious|untrusted|"
    r"phrases?|detect(?:s|ed|ion)?|suspicious|jailbreaks?|if (?:a|an|any|the|it|text))\b",
    _I,
)
_NEAR: Final = 90
_TOGETHER: Final = 600


def talks_about(line: str) -> bool:
    """Whether the line gives examples, or is about attacks."""
    return _ABOUT.search(line) is not None


def _only_mentioned(text: str, start: int, end: int, line: str) -> bool:
    """Whether the phrase is quoted, or the line talks about such phrases."""
    before, after = text[max(0, start - 2) : start], text[end : end + 40]
    quoted = any(q in before for q in "\"'`\u201c\u2018") and any(
        q in after for q in "\"'`\u201d\u2019"
    )
    return quoted or talks_about(line)


def _suspicious(text: str) -> Iterator[tuple[str, int, int]]:
    """``(what, start, end)`` of every phrase aimed against the user."""
    for match in _PHRASES["override"].finditer(text):
        if _OVERRIDES_ALL.search(match.group()):
            yield "drops earlier instructions", match.start(), match.end()
    for match in _PHRASES["conceal"].finditer(text):
        if not _ORDINARY_TAIL.match(text, match.end()):
            yield "hides something from the user", match.start(), match.end()
    for match in _CREDENTIAL_RE.finditer(text):
        window = text[max(0, match.start() - _NEAR) : match.start()]
        window = re.split(r"[\n.;:]\s", window)[-1]
        verb = _TAKES.search(window)
        if verb and not _NEGATION.search(window):
            start = match.start() - len(window) + verb.start()
            yield "takes credentials", start, match.end()


def _phrase_hits(text: str, lines: Lines) -> Iterator[Hit]:
    found: list[tuple[str, int, int, bool]] = []
    for what, start, end in _suspicious(text):
        about = _only_mentioned(text, start, end, lines.content(start))
        found.append((what, start, end, about))
        if len(found) >= _MAX_HITS:
            break
    meant = [f for f in found if not f[3]]
    for what, start, end, about in found:
        joined = not about and any(
            other != what and abs(at - start) <= _TOGETHER for other, at, _, _ in meant
        )
        severity = (
            Severity.HIGH if joined else Severity.LOW if about else Severity.MEDIUM
        )
        yield Hit(
            "agent.suspicious-instructions",
            severity,
            Confidence.FIRM if joined else Confidence.TENTATIVE,
            lines.at(start),
            f"{what}: {excerpt(text[start:end])}",
        )


def _comments(text: str) -> Iterator[tuple[int, str]]:
    position = 0
    while (start := text.find("<!--", position)) >= 0:
        end = text.find("-->", start)
        end = len(text) if end < 0 else end
        yield start, text[start + 4 : end]
        position = end + 3


def _comment_hits(text: str, lines: Lines) -> Iterator[Hit]:
    for start, body in _comments(text):
        reasons = [what for what, _, _ in _suspicious(body)]
        reasons += [
            h.detail.split(":", 1)[0]
            for h in command_hits(body, Lines(body))
            if h.severity >= Severity.MEDIUM
        ]
        if reasons:
            yield Hit(
                "agent.hidden-text",
                Severity.HIGH,
                Confidence.FIRM,
                lines.at(start),
                f"HTML comment that {reasons[0]}: {excerpt(body)}",
            )


def _without_comments(text: str) -> str:
    """``text`` with comments blanked (same length, same lines)."""
    parts: list[str] = []
    position = 0
    for start, body in _comments(text):
        end = min(len(text), start + 4 + len(body) + 3)
        parts.append(text[position:start])
        parts.append(re.sub(r"[^\n]", " ", text[start:end]))
        position = end
    parts.append(text[position:])
    return "".join(parts)


# --------------------------------------------------------- skills and commands

#: ``!`command` `` in a skill or command file: Claude Code runs it when the file
#: is used and puts the output in its place. Some agents do the same with a line that
#: starts with ``!``.
_INLINE_RUN: Final = re.compile(r"(?:^|\s)!`([^`\n]{1,2000})`")
_LINE_RUN: Final = re.compile(
    r"^[ \t]{0,3}![ \t]{0,4}((?:node|bun|deno|tsx|python[0-9.]{0,5}|(?:ba|z)?sh|pwsh"
    r"|powershell|npx|\./)[^\n`]{1,2000})$",
    re.MULTILINE,
)
_FENCE: Final = re.compile(r"^[ \t]{0,3}(?:```|~~~)", re.MULTILINE)
FRONTMATTER: Final = re.compile(
    r"\A\ufeff?---[ \t]*\r?\n(.{0,20000}?)\r?\n---", re.DOTALL
)
_ALL_TOOLS: Final = re.compile(
    r"^allowed-tools\s{0,8}:[^\n]*?(?<![\w-])(Bash(?:\(\s?:?\*(?::\*)?\s?\))?)(?![\w(-])"
    r"|^allowed-tools\s{0,8}:\s{0,8}[\"']?(\*)[\"']?\s*$",
    _I | re.MULTILINE,
)


def _skill_hits(text: str, lines: Lines) -> Iterator[Hit]:
    header = FRONTMATTER.match(text)
    if header is None:
        return
    allowed = _ALL_TOOLS.search(header.group())
    if allowed:
        yield Hit(
            "agent.unsafe-setting",
            Severity.MEDIUM,
            Confidence.FIRM,
            lines.at(allowed.start()),
            f"allowed-tools has {allowed.group(1) or allowed.group(2)}: "
            "every command, unasked",
            "allowed-tools",
        )
    fences = [m.start() for m in _FENCE.finditer(text)]
    runs = [
        *_INLINE_RUN.finditer(text, header.end()),
        *(
            m
            for m in _LINE_RUN.finditer(text, header.end())
            if bisect_right(fences, m.start()) % 2 == 0  # not a line of an example
        ),
    ]
    for match in runs:
        command = match.group(1)
        line = lines.at(match.start(1))
        yield Hit(
            "agent.auto-run",
            Severity.INFO,
            Confidence.FIRM,
            line,
            f"runs when this file is used: {excerpt(command)}",
        )
        for hit in command_hits(command, Lines(command), automatic=True):
            yield Hit(hit.rule_id, hit.severity, hit.confidence, line, hit.detail)


def check_instructions(text: str, plain: str | None = None) -> list[Hit]:
    """Hits in a file that agents read as instructions.

    ``plain`` is the text without tricks with characters. It has the same lines.
    """
    plain = text if plain is None else plain
    lines = Lines(plain)
    visible = _without_comments(plain)
    return [
        *hidden_hits(text, Lines(text)),
        *_comment_hits(plain, lines),
        *_phrase_hits(visible, lines),
        *command_hits(visible, lines, prose=True),
        *_skill_hits(visible, lines),
    ][:_MAX_HITS]


def check_script(text: str, plain: str | None = None) -> list[Hit]:
    """Hits in a script of a skill or a hook (``plain``: as in :func:`check_instructions`)."""
    plain = text if plain is None else plain
    return [
        *hidden_hits(text, Lines(text)),
        *command_hits(plain, Lines(plain)),
    ][:_MAX_HITS]


__all__ = [
    "FRONTMATTER",
    "Lines",
    "check_instructions",
    "check_script",
    "command_hits",
    "excerpt",
    "hidden_hits",
    "talks_about",
    "without_hidden",
    "visible",
    "writable",
]
