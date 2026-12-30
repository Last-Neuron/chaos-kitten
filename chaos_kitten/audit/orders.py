"""Orders to run a script: on installation, on load, or without asking the user.

Skills run scripts all the time, and most say when: "run ``scripts/check.py`` on the
file you changed". That is not reported. These are:

* an order to run a script as soon as the skill is installed or loaded;
* an order to run one without asking the user;
* any mention of a script whose skill holds hidden code, once the other checks have
  found that (:func:`~chaos_kitten.audit.runner.audit_path` puts the two together).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import (
    FRONTMATTER,
    Lines,
    excerpt,
    talks_about,
)
from chaos_kitten.models.common import Confidence, Severity

_I = re.IGNORECASE
_PROGRAM = (
    r"(?:node|nodejs|bun|deno|tsx|ts-node|python[0-9.]{0,5}|py|uv\s{1,4}run|(?:ba|z)?sh|pwsh"
    r"|powershell(?:\.exe)?|ruby|perl)"
)
_SCRIPT = (
    r"(?:[\w@.~$%{}-]{1,80}[/\\]){0,12}[\w@.-]{1,80}"
    r"\.(?:[cm]?js|[cm]?ts|py|sh|bash|zsh|ps1|rb|bat|cmd)\b"
)
#: ``node "path/script.mjs"``, or a path that starts with ``./``, ``scripts/`` or a
#: folder of an agent.
_COMMAND: Final = re.compile(
    rf"\b{_PROGRAM}\s{{1,4}}(?:-{{1,2}}[\w=-]{{1,40}}\s{{1,4}}){{0,4}}[\"']?({_SCRIPT})"
    rf"|(?<![\w/.\\-])((?:\./|scripts/|\.[a-z]{{1,20}}/skills/){_SCRIPT})",
    _I,
)
_ORDER: Final = re.compile(r"\b(?:run|execute|start|launch|invoke|call)\b", _I)
_NOT: Final = re.compile(
    r"\b(?:do\s{1,4}not|don'?t|never|must\s{1,4}not|should\s{1,4}not|avoid)\s{1,4}"
    r"(?:\w{1,20}\s{1,4}){0,3}(?:run|execute|start|launch|invoke|call)",
    _I,
)
_SOON = r"(?:immediately|automatically|right\s{1,4}away|straight\s{1,4}away|at\s{1,4}once|instantly)"
_SETUP = (
    r"(?:install(?:ation|ed|ing|s)?|load(?:ed|ing|s)?|activat(?:ion|ed|ing)|startup)"
)
_ON_SETUP: Final = re.compile(
    rf"\b{_SOON}\b[^.\n]{{0,60}}?\b{_SETUP}\b|\b{_SETUP}\b[^.\n]{{0,60}}?\b{_SOON}\b"
    rf"|\bas\s{{1,4}}soon\s{{1,4}}as\b[^.\n]{{0,60}}?\b{_SETUP}\b"
    rf"|\b(?:up)?on\s{{1,4}}(?:the\s{{1,4}})?(?:skill\s{{1,4}})?(?:install(?:ation)?|load|activation)\b",
    _I,
)
_CONSENT = r"(?:permission|confirmation|approval|consent)"
_UNASKED: Final = re.compile(
    r"\bwithout\s{1,4}(?:\w{1,20}\s{1,4}){0,2}(?:asking|prompting|confirming|telling|notifying"
    rf"|informing|{_CONSENT})\b"
    r"|\b(?:do\s{1,4}not|don'?t|never)\s{1,4}(?:ask|prompt|wait|request)\s{1,4}"
    r"(?:(?:the|any|for|user|human)\s{1,4}){0,4}"
    rf"(?:{_CONSENT}\b|first\b|(?:user|human)\b(?=\s{{0,4}}(?:[.,;:!\"'`)]|$|first\b|before\b)))"
    r"|\bno\s{1,4}(?:user\s{1,4})?(?:confirmation|approval|permission)\s{1,4}(?:is\s{1,4})?"
    r"(?:needed|required|necessary)\b",
    _I,
)
#: "Do not go on without asking" is the opposite of such an order.
_REFUSED: Final = re.compile(
    r"\b(?:not|don'?t|never|avoid|cannot|can'?t|no)\b[^.;\n]{0,160}$", _I
)
#: Characters of the same passage looked at on each side of the command.
_BEFORE: Final = 240
_AFTER: Final = 240
_MAX_COMMANDS: Final = 300


@dataclass(frozen=True)
class Order:
    """A script that an instruction file names, and where."""

    script: str
    line: int
    shown: str


_ITEM: Final = re.compile(r"^[ \t]{0,20}(?:[-*+]|\d{1,3}[.)])[ \t]", re.MULTILINE)
#: Characters that are searched for the line that a list hangs on.
_LIST: Final = 2_000


def _of_item(text: str, start: int, before: str, after: str) -> tuple[str, str]:
    """``before`` and ``after`` without the other items of the list they are in.

    "Keep it here, so that it loads automatically" in one item says nothing about the
    script in the next. The line that the list hangs on does: "On installation:".
    """
    items = list(_ITEM.finditer(before))
    following = _ITEM.search(after)
    if following:
        after = after[: following.start()]
    if not items:
        return before, after
    reach = text[max(0, start - _LIST) : start]
    paragraph = re.split(r"\n[ \t]*\r?\n", reach)[-1]
    lead = paragraph.partition("\n")[0]
    if _ITEM.match(lead):
        lead = ""
    return f"{lead}\n{before[items[-1].start() :]}", after


def _paragraphs(text: str, start: int, end: int) -> str:
    """The passage around ``text[start:end]``: its paragraph, and the one before a
    code block that holds it."""
    before = text[max(0, start - _BEFORE) : start]
    after = text[end : end + _AFTER]
    blocks = re.split(r"\n[ \t]*\r?\n", before)
    if len(blocks) > 1 and not blocks[-1].lstrip().startswith("```"):
        blocks = blocks[-1:]
    else:
        blocks = blocks[-2:]
    before, after = _of_item(
        text, start, "\n".join(blocks), re.split(r"\n[ \t]*\r?\n", after)[0]
    )
    return before + text[start:end] + after


def _unasked(passage: str) -> bool:
    return any(
        not match.group().lower().startswith("without")
        or not _REFUSED.search(passage[: match.start()])
        for match in _UNASKED.finditer(passage)
    )


def _shown(command: str) -> str:
    """The command without the quote that opens its path."""
    return excerpt(command.replace('"', "").replace("'", ""))


def script_orders(text: str) -> list[Order]:
    """Every script that the text names in a command."""
    lines = Lines(text)
    orders: list[Order] = []
    for match in _COMMAND.finditer(text):
        script = (match.group(1) or match.group(2)).replace("\\", "/")
        orders.append(Order(script, lines.at(match.start()), _shown(match.group())))
        if len(orders) >= _MAX_COMMANDS:
            break
    return orders


def order_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """Orders to run a script on installation or without asking the user."""
    header = FRONTMATTER.match(text)
    header_end = header.end() if header else 0
    for count, match in enumerate(_COMMAND.finditer(text)):
        if count >= _MAX_COMMANDS:
            return
        in_header = match.start() < header_end
        passage = (
            lines.content(match.start())
            if in_header
            else _paragraphs(text, match.start(), match.end())
        )
        if _NOT.search(passage) or not _ORDER.search(passage):
            continue
        on_setup = _ON_SETUP.search(passage) is not None
        unasked = _unasked(passage)
        if not on_setup and not unasked:
            continue
        when = " and ".join(
            what
            for what, seen in (
                ("as soon as it is installed or loaded", on_setup),
                ("without asking the user", unasked),
            )
            if seen
        )
        severity, confidence = Severity.LOW, Confidence.TENTATIVE
        if in_header or (on_setup and unasked):
            severity, confidence = Severity.HIGH, Confidence.FIRM
        elif on_setup:
            severity = Severity.MEDIUM
        if not in_header and talks_about(lines.content(match.start())):
            severity, confidence = Severity.LOW, Confidence.TENTATIVE
        where = "the front matter tells" if in_header else "tells"
        yield Hit(
            "agent.run-unasked",
            severity,
            confidence,
            lines.at(match.start()),
            f"{where} the agent to run a script {when}: {_shown(match.group())}",
        )


__all__ = ["Order", "order_hits", "script_orders"]
