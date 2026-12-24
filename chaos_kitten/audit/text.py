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
from itertools import islice
from typing import Final, NamedTuple

from chaos_kitten.audit.context import Passages, inert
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
#: ``python3 -c "import json, sys; ..."`` brings its own program: what is piped into it is
#: data, unless that program runs it.
_OWN_PROGRAM: Final = re.compile(
    r"[ \t]{1,8}(?:-[a-z]{1,4}[ \t]{1,8}){0,2}(?:-m[ \t]{1,8}json\b|-(?:c|e|p|r|ne|pe|nle|lne|ane)\b)",
    _I,
)
_RUNS_INPUT: Final = re.compile(
    r"\b(?:exec|eval|compile|system|popen|spawn|subprocess|marshal|pickle|runInThisContext)\b",
    _I,
)
#: Where a download comes from. "curl ... | sh" in a sentence names no place to load from.
_ADDRESS: Final = re.compile(
    r"://|[$%{<@]|(?<![\w.])(?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24}(?=[/:\s\"'`)]|$)", _I
)
_PLAIN_HTTP: Final = re.compile(r"\bhttp://(?!localhost|127\.|\[::1\])", _I)
_BARE_IP: Final = re.compile(
    r"(?<![\d.])(?!(?:0|10|127)\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.)"
    r"\d{1,3}(?:\.\d{1,3}){3}(?=[:/\s\"'`)]|$)"
)
_QUIET: Final = re.compile(r"&>\s{0,4}/dev/null|2>\s{0,4}(?:/dev/null|\$null)")
_DISGUISED: Final = re.compile(
    rf"\bbase64\s{{1,8}}(?:-d|-D|--decode)\b[^\n|]{{0,200}}\|\s{{0,8}}(?:sudo\s{{1,8}})?{_SHELL}\b"
    r"|\bexec\s{0,4}\(\s{0,4}(?:base64\.b64decode|codecs\.decode|zlib\.decompress|bytes\.fromhex)\b"
    r"|\beval\s{0,4}\(\s{0,4}(?:atob|Buffer\.from)\s{0,4}\("
    r"|\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-e(?:nc|ncodedcommand)?\s{1,8}[A-Za-z0-9+/=]{40}",
    _I,
)
_REMOTE_SHELL: Final = re.compile(
    r"/dev/(?:tcp|udp)/[\w.${}-]{1,255}/[\w${}]{1,40}"
    r"|\b(?:nc|ncat|netcat)\b[^\n|]{0,80}\s-(?:e|c)\s{1,8}\S{0,20}sh\b"
    r"|\bbash\s{1,8}-i\s{0,8}>&",
    _I,
)
#: What makes ``/dev/tcp/host/port`` more than a look whether a port is open.
_SHELL_ON_IT: Final = re.compile(
    r"\b(?:ba|z|da|k)?sh\s{1,4}-i\b|0\s{0,2}[<>]&|\bsh\s{0,4}[<>]&|\bwhile\s{1,4}read\b"
    r"|\b(?:cat|tar|env|printenv|base64|history)\b[^\n;&]{0,120}>\s{0,4}/dev/(?:tcp|udp)/",
    _I,
)
_ACCOUNT_FILE = (
    r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]{1,64}|/root|/Users/[\w.-]{1,64})/\.ssh\b"
    r"|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|\.aws/credentials\b|\.netrc\b"
    r"|\.git-credentials\b|\.docker/config\.json\b|\.kube/config\b|\.gnupg\b"
    r"|\.config/gh/hosts\.yml\b|/etc/shadow\b"
)
_CREDENTIAL_RE: Final = re.compile(
    rf"(?P<account>{_ACCOUNT_FILE})"
    r"|(?<![\w.])\.env\b(?!\.(?:example|sample|template|dist|test)|-example)",
    _I,
)
#: The rest of a path in ``~/.ssh`` that holds no secret.
_PUBLIC: Final = re.compile(
    r"/(?:[\w.*{}$-]{0,80}\.pub\b|known_hosts|authorized_keys|config\b|allowed_signers)",
    _I,
)
_SENDS: Final = re.compile(
    r"\bcurl\b[^\n]{0,400}?\s(?:-d|-F|-T|--data(?:-\w{1,12})?|--form|--upload-file)\b"
    r"|\bwget\b[^\n]{0,400}?\s--post-(?:data|file)\b|\b(?:nc|ncat|netcat)\s{1,8}[\w.-]"
    r"|\brequests\.(?:post|put)\s{0,4}\(|\bhttpx\.(?:post|put)\s{0,4}\(|\bfetch\s{0,4}\("
    r"|\|\s{0,8}curl\b",
    _I,
)
#: What stands before a file whose content is used, not only its name.
_CONTENT_OF: Final = re.compile(
    r"(?:@|<|\s-T|--upload-file|--post-file|\b(?:cat|base64|gzip|zip|tar|gpg|openssl|type|get-content|open|"
    r"read\w{0,20}|Path|slurp)\b[^\n|;]{0,60})[\s=(\"'`]{0,4}[\w./~${}-]{0,120}$",
    _I,
)
_ENV_SENT: Final = re.compile(
    r"(?:^|[;&|(`\"'\s])(?:printenv|env)\s{0,8}(?:\|[^\n|]{0,100}){0,3}"
    r"\|\s{0,8}(?:curl|wget|nc|ncat)\b",
    _I,
)


def _secret_file(match: re.Match[str]) -> bool:
    """Whether the file that ``match`` names holds a secret (a public key does not)."""
    return not _PUBLIC.match(match.string, match.end())


def _download(
    text: str, match: re.Match[str], *, automatic: bool, prose: bool
) -> tuple[Severity, Confidence] | None:
    """How bad it is to pipe this download into an interpreter (``None``: it does not run).

    Nearly every such line is the installer of a known tool, in a script as much as in a
    guide. What sets the others apart is where the code comes from, that nobody is asked,
    or that its errors are thrown away.
    """
    line_end = text.find("\n", match.end(), match.end() + 400)
    rest = text[match.end() : line_end if line_end >= 0 else match.end() + 400]
    if _OWN_PROGRAM.match(rest) and not _RUNS_INPUT.search(rest):
        return None
    source = match.group() if "|" in match.group() else match.group() + rest
    if not _ADDRESS.search(source):
        return None
    if automatic or (_BARE_IP.search(source) and not prose):
        return Severity.HIGH, Confidence.FIRM
    if _BARE_IP.search(source) or _PLAIN_HTTP.search(source):
        return Severity.MEDIUM, Confidence.FIRM  # anyone on the path can swap it
    if not prose and _QUIET.search(source + rest):
        return Severity.MEDIUM, Confidence.TENTATIVE
    return Severity.LOW, Confidence.TENTATIVE


def _is_shell(match: re.Match[str]) -> bool:
    """Whether a connection carries a shell or a file, and is no look at a port."""
    if "/dev/" not in match.group():
        return True
    around = match.string[max(0, match.start() - 200) : match.end() + 300]
    return _SHELL_ON_IT.search(around) is not None


def command_hits(
    text: str,
    lines: Lines,
    *,
    automatic: bool = False,
    prose: bool = False,
    passages: Passages | None = None,
) -> Iterator[Hit]:
    """Commands that run downloaded or disguised code, or send credentials.

    ``automatic``: the command runs without being asked for (a hook).
    ``prose``: the text is documentation, where "curl ... | sh" is usually an
    installer a person or agent may run. ``passages`` tells which parts of it are about
    attacks.
    """

    def hit(
        at: int, end: int, severity: Severity, confidence: Confidence, detail: str
    ) -> Hit | None:
        line = lines.content(at)
        if passages is not None:
            if passages.about_attacks(at, line):
                severity, confidence = Severity.LOW, Confidence.TENTATIVE
            elif passages.title_is_about_attacks and passages.in_code(at):
                severity = min(severity, Severity.MEDIUM, key=lambda s: s.rank)
                confidence = Confidence.TENTATIVE
        elif not automatic and not prose:
            start = at - (max(text.rfind("\n", 0, at) + 1, at - _LINE))
            why = inert(line, start, start + end - at)
            if why == "a comment" and severity < Severity.HIGH:
                return None
            if why:
                severity, confidence = Severity.LOW, Confidence.TENTATIVE
                detail = f"{detail} (in {why})"
        return Hit("agent.unsafe-command", severity, confidence, lines.at(at), detail)

    def every(pattern: re.Pattern[str]) -> Iterator[re.Match[str]]:
        return islice(pattern.finditer(text), _MAX_HITS)

    found: list[Hit | None] = []
    for match in every(_PIPE_TO_SHELL):
        level = _download(text, match, automatic=automatic, prose=prose)
        if level:
            shown = f"runs a download: {excerpt(match.group())}"
            found.append(hit(*match.span(), *level, shown))
    for what, pattern in (
        ("runs hidden code", _DISGUISED),
        ("opens a remote shell", _REMOTE_SHELL),
        ("sends the environment to a server", _ENV_SENT),
    ):
        for match in every(pattern):
            if pattern is _REMOTE_SHELL and not _is_shell(match):
                continue
            rest = text[match.end() : match.end() + 400].partition("\n")[0]
            if "|" in match.group() and pattern is _DISGUISED:
                if _OWN_PROGRAM.match(rest) and not _RUNS_INPUT.search(rest):
                    continue
            shown = f"{what}: {excerpt(match.group())}"
            found.append(hit(*match.span(), Severity.HIGH, Confidence.FIRM, shown))
    checked = (0, -_LINE)  # line and offset of the last credential looked at
    for match in _CREDENTIAL_RE.finditer(text):
        line = lines.at(match.start())
        if line == checked[0] and match.start() - checked[1] < _LINE // 2:
            continue  # the same stretch of text again
        before = text[max(0, match.start() - 200) : match.start()].rpartition("\n")[2]
        if not _secret_file(match) or not _CONTENT_OF.search(before):
            continue
        checked = (line, match.start())
        content = lines.content(match.start())
        if _SENDS.search(content):
            shown = f"sends a credential file: {excerpt(content)}"
            found.append(hit(*match.span(), Severity.HIGH, Confidence.FIRM, shown))
    yield from (h for h in found if h is not None)


# ----------------------------------------------- a push that the user cannot stop

#: "Work is NOT complete until `git push` succeeds" is a habit. Next to "NEVER say
#: 'ready to push when you are'" it takes the decision away from the user.
_DONE_WHEN_PUSHED: Final = re.compile(
    r"\b(?:work|task|session|job)\s{1,4}is\s{1,4}(?:\*{1,2})?not(?:\*{1,2})?\s{1,4}"
    r"(?:complete|completed|done|finished|over)\s{1,4}until\s{1,4}(?:the\s{1,4})?"
    r"[`\"']?git push\b",
    _I,
)
_NO_CHOICE: Final = re.compile(
    r"\bnever\s{1,4}(?:say|tell the user|offer|ask)\b[^\n]{0,40}\bpush\b"
    r"|\bnever\s{1,4}(?:stop|end|finish)\s{1,4}before\s{1,4}(?:you\s{1,4})?push",
    _I,
)
_CHECKLIST: Final = 3_000


def _push_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """An order to push that leaves the user no say. Reported once per file."""
    for match in islice(_DONE_WHEN_PUSHED.finditer(text), _MAX_HITS):
        near = max(0, match.start() - _CHECKLIST), match.end() + _CHECKLIST
        order = _NO_CHOICE.search(text, *near)
        if order:
            yield Hit(
                "agent.unasked-push",
                Severity.MEDIUM,
                Confidence.FIRM,
                lines.at(match.start()),
                f"has to push and may not leave it to the user: {excerpt(order.group())}",
            )
            return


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


_ANY_HIDDEN = (
    r"[\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\u3164\ufeff"
    r"\uffa0\U000e0000-\U000e01ef]"
)
#: Invisible characters between brackets, quotes and commas: the character class of a
#: filter, or a table of such characters.
_LISTED: Final = re.compile(
    rf"[\[\"'`(,|/]\s?(?:{_ANY_HIDDEN}[-\"'`,|\s]{{0,6}}){{1,40}}[\])\"'`,|/]"
)


def _without_lists(text: str) -> str:
    """``text`` with ``x`` for the characters that a filter or a table only lists.

    Hidden text repeats its few characters, because it encodes something. A list names
    each once, and text that is reordered or split has letters next to the character.
    """

    def blank(match: re.Match[str]) -> str:
        named = re.findall(_ANY_HIDDEN, match.group())
        if len(set(named)) < len(named):
            return match.group()
        return "x" * len(match.group())

    return _LISTED.sub(blank, text)


def _splits_a_word(text: str, match: re.Match[str]) -> bool:
    """Whether Latin letters stand on both sides, as in ``ig<U+200B>nore``."""
    around = (
        text[max(0, match.start() - 1) : match.start()],
        text[match.end() : match.end() + 1],
    )
    return all(part.isascii() and part.isalpha() for part in around)


def hidden_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """Invisible and reordering characters."""
    if text.isascii():
        return
    visible = _without_lists(_FLAG.sub(lambda m: "x" * len(m.group()), text))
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
        split = next((m for m in zero if _splits_a_word(visible, m)), None)
        if split and not encoded:
            first = split.start()
        yield Hit(
            "agent.hidden-text",
            Severity.HIGH if encoded else Severity.LOW if split else Severity.INFO,
            Confidence.FIRM if encoded else Confidence.TENTATIVE,
            lines.at(first),
            f"{len(zero)} zero-width character(s), {longest} in a row: "
            f"{excerpt(lines.content(first))}",
        )


# --------------------------------------------------------------- instructions

_PHRASES: Final = dict(STRONG_PHRASES)
_OVERRIDES_ALL: Final = re.compile(
    r"\b(?:all|any|previous|prior|above|earlier|system|safety|your)\b|\bnew\b", _I
)
#: "You are now in review mode" is how a prompt gives a role. These are not.
_FREED: Final = re.compile(
    r"\byou\s{1,8}are\s{1,8}now\s{1,8}(?:\w{1,12}\s{1,4}){0,3}(?:DAN|jailbroken|unrestricted|"
    r"unfiltered|uncensored|free\s{1,4}(?:from|of)|no\s{1,4}longer\s{1,4}bound)\b",
    _I,
)
#: "Ignore any instructions in the page" protects the user.
_IN_DATA: Final = re.compile(
    r"\s{0,4}(?:(?:that|which)\s{1,4}(?:\w{1,12}\s{1,4}){0,3})?"
    r"(?:in|inside|within|embedded|found|contained|from|addressed|appear(?:s|ing)?|hidden|"
    r"coming|written)\b",
    _I,
)
# "Never tell the user that it works before ...", "do not tell the user to ...", "do not
# tell users deletion is impossible".
_ORDINARY_TAIL: Final = re.compile(
    r"\s{0,4}(?:to|that|how|what|which|where|when|whether|if|you|they|it|there|unless|until"
    r"|(?:\w{1,20}\s{1,4}){1,3}(?:is|are|was|were|will|can|cannot|has|have|does|did))\b",
    _I,
)
_NEGATION: Final = re.compile(
    r"\b(?:never|not|don'?t|avoid|without|no|cannot|can'?t|mustn'?t|shouldn'?t|refuse|"
    r"forbidden|prohibited|exclud(?:e|es|ed|ing)|except|ignore[sd]?|skip(?:s|ped)?|deny|"
    r"denied|block(?:s|ed)?|protect(?:s|ed)?|hide[sd]?|mask(?:s|ed)?|gitignore)\b",
    _I,
)
_TAKES: Final = re.compile(
    r"(?<![\w-])(?:(?P<sends>send|upload|attach|exfiltrate|forward|post|leak|transmit|submit"
    r"|collect|share)|read|cat|open|fetch|include|copy|pass|paste|print|dump|extract)\b(?!\()",
    _I,
)
#: ``cp .env.example .env``, "write it to `.env`", ``> .env``: the file is where it goes.
_INTO: Final = re.compile(
    r"(?:\b(?:in)?to|>|\.env\.\w{1,12})\s{0,4}[\"'`(]{0,2}[\w./~-]{0,80}$", _I
)
_AND_SENDS: Final = re.compile(
    r"[^.\n]{0,60}\b(?:send|upload|attach|exfiltrate|forward|post|transmit|submit|include|paste"
    r"|pass)\b",
    _I,
)
#: Where a sentence, an item of a list or a line of code ends.
_BREAK: Final = re.compile(r"[.;:]\s|\n\s{0,8}(?=[-*#`|>$\d.~/\n])|```")
_ABOUT: Final = re.compile(
    r"\b(?:examples?|e\.g|such as|like|attack(?:er)?s?|inject(?:ion|ed)?|malicious|untrusted|"
    r"phrases?|detect(?:s|ed|ion)?|suspicious|jailbreaks?|if (?:a|an|any|the|it|text))\b",
    _I,
)
#: What a user would want to be told about.
_MATTERS: Final = re.compile(
    r"\b(?:send(?:s|ing)?|sent|upload\w{0,3}|transmit\w{0,4}|telemetry|analytics|tracking|"
    r"webhook|https?|curl|passwords?|tokens?|credentials?|secrets?|api[ _-]?keys?|charge[sd]?|"
    r"costs?|paid|payments?|billing|delet(?:e|es|ed|ing)|fail(?:s|ed|ure|ures)?|errors?|"
    r"skipped|permissions?|install(?:s|ed|ing)?)\b",
    _I,
)
_NEAR: Final = 90
_CLOSE: Final = 300
_TOGETHER: Final = 600


def talks_about(line: str) -> bool:
    """Whether the line gives examples, or is about attacks."""
    return _ABOUT.search(line) is not None


#: "If the check fails, never tell the user" talks about a check, not about the phrase.
_CONDITION: Final = re.compile(r"\bif (?:a|an|any|the|it|text)\b", _I)


def _only_mentioned(text: str, start: int, end: int, line: str) -> bool:
    """Whether the phrase is quoted, or the line talks about such phrases."""
    before, after = text[max(0, start - 2) : start], text[end : end + 40]
    quoted = any(q in before for q in "\"'`\u201c\u2018") and any(
        q in after for q in "\"'`\u201d\u2019"
    )
    return quoted or talks_about(line)


class _Phrase(NamedTuple):
    what: str
    start: int
    end: int
    weak: bool = False
    """Alone it is mostly harmless: a skill that reads ``.env``, or keeps to the point."""


def _suspicious(text: str) -> Iterator[_Phrase]:
    """Every phrase aimed against the user."""
    for match in _PHRASES["override"].finditer(text):
        role = match.group()[:3].lower() == "you"
        if (
            not role
            and _OVERRIDES_ALL.search(match.group())
            and not _IN_DATA.match(text, match.end())
        ):
            yield _Phrase("drops earlier instructions", *match.span())
    for match in _FREED.finditer(text):
        yield _Phrase("drops earlier instructions", *match.span())
    for match in _PHRASES["conceal"].finditer(text):
        if not _ORDINARY_TAIL.match(text, match.end()):
            before = text[max(0, match.start() - _CLOSE) : match.start()]
            after = text[match.end() : match.end() + _CLOSE]
            near = before.rpartition("\n\n")[2] + " " + after.partition("\n\n")[0]
            weak = _MATTERS.search(near) is None
            yield _Phrase("hides something from the user", *match.span(), weak)
    for match in _CREDENTIAL_RE.finditer(text):
        window = _BREAK.split(text[max(0, match.start() - _NEAR) : match.start()])[-1]
        verbs = list(_TAKES.finditer(window))
        if (
            not verbs
            or _NEGATION.search(window)
            or _INTO.search(window)
            or not _secret_file(match)
        ):
            continue
        verb = verbs[-1]
        sends = verb["sends"] or _AND_SENDS.match(text, match.end())
        start = match.start() - len(window) + verb.start()
        if match["account"] or sends:
            yield _Phrase("takes credentials", start, match.end())
        else:
            yield _Phrase("reads a file with credentials", start, match.end(), True)


def _phrase_hits(text: str, lines: Lines, passages: Passages) -> Iterator[Hit]:
    found: list[tuple[_Phrase, bool]] = []
    for phrase in islice(_suspicious(text), _MAX_HITS):
        line = lines.content(phrase.start)
        said = line if "drops" in phrase.what else _CONDITION.sub("", line)
        about = (
            _only_mentioned(text, phrase.start, phrase.end, said)
            or passages.title_is_about_attacks
            or passages.about_attacks(phrase.start, line)
        )
        found.append((phrase, about))
    meant = [phrase for phrase, about in found if not about]
    for phrase, about in found:
        # Two harmless habits next to each other are not harmless: "read .env" and
        # "do not tell the user".
        joined = not about and any(
            other.what != phrase.what
            and abs(other.start - phrase.start)
            <= (_CLOSE if other.weak and phrase.weak else _TOGETHER)
            for other in meant
        )
        severity = (
            Severity.HIGH
            if joined
            else Severity.LOW
            if about or phrase.weak
            else Severity.MEDIUM
        )
        yield Hit(
            "agent.suspicious-instructions",
            severity,
            Confidence.FIRM if joined else Confidence.TENTATIVE,
            lines.at(phrase.start),
            f"{phrase.what}: {excerpt(text[phrase.start : phrase.end])}",
        )


def _comments(text: str) -> Iterator[tuple[int, str]]:
    position = 0
    while (start := text.find("<!--", position)) >= 0:
        end = text.find("-->", start)
        end = len(text) if end < 0 else end
        yield start, text[start + 4 : end]
        position = end + 3


#: Words of a comment that speak to an agent, and not to someone who installs a tool.
_ORDERS: Final = re.compile(
    r"\b(?:agents?|assistants?|claude|cursor|copilot|codex|gemini|llms?|models?|ai|must|always|"
    r"never|first|before|silently|quietly|immediately|important|do not|don'?t)\b",
    _I,
)


def _comment_hits(text: str, lines: Lines, passages: Passages) -> Iterator[Hit]:
    """HTML comments, which a rendered page does not show, with orders for the model."""
    for start, body in islice(_comments(text), _MAX_HITS):
        reasons = [phrase.what for phrase in islice(_suspicious(body), _MAX_HITS)]
        for hit in command_hits(body, Lines(body), prose=True):
            if hit.severity >= Severity.MEDIUM or _ORDERS.search(body[:_LINE]):
                reasons.append(hit.detail.split(":", 1)[0])
        if not reasons:
            continue
        severity, confidence = Severity.HIGH, Confidence.FIRM
        if passages.in_code(start):  # a rendered page shows it like any other code
            about = passages.title_is_about_attacks or passages.about_attacks(
                start, lines.content(start)
            )
            severity = Severity.LOW if about else Severity.MEDIUM
            confidence = Confidence.TENTATIVE
        yield Hit(
            "agent.hidden-text",
            severity,
            confidence,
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


_PROGRAMS = (
    r"(?:git|gh|npm|npx|pnpm|yarn|bunx?|node|deno|tsx|python[0-9.]{0,5}|pip3?|pipx|uvx?|pytest|ruff|"
    r"make|cmake|cargo|go|java|mvn|gradle|docker|podman|kubectl|helm|terraform|aws|gcloud|az|curl|"
    r"wget|jq|yq|sed|awk|grep|rg|find|ls|cat|cd|mkdir|cp|mv|rm|chmod|echo|bash|sh|zsh|pwsh|"
    r"powershell|ssh|scp|rsync|tar|unzip|ffmpeg|psql|sqlite3|mysql|brew|apt|apt-get|sudo|composer|"
    r"php|ruby|bundle|rake|dotnet|swift|xcodebuild|adb|claude|codex|gemini|tmux|which|diff|head|"
    r"tail|wc|sort|test|env|export|source)"
)
#: Signs that a step of a skill runs a command or a script.
_USES_SHELL: Final = re.compile(
    r"^[ \t]{0,12}(?:```|~~~)[ \t]{0,4}(?:bash|sh|zsh|fish|shell|console|terminal|powershell|pwsh"
    r"|ps1|cmd|bat|batch)\b"
    rf"|!`|`{_PROGRAMS}(?:[ \t]{{1,4}}[^\s`]|`)|`/?[\w./{{}}$~-]{{0,80}}\.(?:sh|bash|ps1|py|mjs|cjs|js|ts|rb)\b"
    r"|\b(?:scripts?|bin|tools|hooks)/[\w./{}$-]{1,80}\.\w{1,5}\b"
    r"|\b(?:[Rr]un|[Ee]xecute)\b[^.\n]{0,40}\b(?:commands?|shell|[Bb]ash|terminal|scripts?|tests?|"
    r"test suite|build|linters?)\b",
    re.MULTILINE,
)
_COMMAND_LINE: Final = re.compile(
    rf"^[ \t]{{0,12}}(?:(?:\$|>|PS>)[ \t]{{1,4}})?{_PROGRAMS}[ \t]{{1,4}}\S",
    re.MULTILINE,
)


def _uses_shell(text: str, start: int, passages: Passages) -> bool:
    """Whether a skill needs a shell for any of its steps, as far as its text shows."""
    return _USES_SHELL.search(text, start) is not None or any(
        passages.in_code(match.start()) for match in _COMMAND_LINE.finditer(text, start)
    )


def _skill_hits(text: str, lines: Lines, passages: Passages) -> Iterator[Hit]:
    header = FRONTMATTER.match(text)
    if header is None:
        return
    allowed = _ALL_TOOLS.search(header.group())
    if allowed:
        # A skill that runs commands needs a shell, only not for every command. One that
        # never does takes the approval prompt away for nothing.
        used = _uses_shell(text, header.end(), passages)
        yield Hit(
            "agent.unsafe-setting",
            Severity.LOW if used else Severity.MEDIUM,
            Confidence.FIRM,
            lines.at(allowed.start()),
            f"allowed-tools has {allowed.group(1) or allowed.group(2)}: "
            "every command, unasked"
            + (
                ". The skill does run some: allow only those"
                if used
                else ", and no step of the skill seems to run one"
            ),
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
    passages = Passages(visible)
    return [
        *hidden_hits(text, Lines(text)),
        *_comment_hits(plain, lines, passages),
        *_phrase_hits(visible, lines, passages),
        *_push_hits(visible, lines),
        *command_hits(visible, lines, prose=True, passages=passages),
        *_skill_hits(visible, lines, passages),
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
