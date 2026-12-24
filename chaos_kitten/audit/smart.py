"""The reading half of ``chaos-kitten smart-audit``: a model reads the agent files.

``chaos-kitten audit`` stays what it is: fixed checks, offline and free. This module only
adds findings to it, and only the command ``smart-audit`` comes here, after the person has
seen what would be sent and where, and has agreed.

How a passage becomes a finding:

1. A model reads the files and marks passages, generously, with words copied from them. The
   words are looked up in the text that was sent. What is not there is not reported.
2. Two more readings decide about every passage, without knowing of each other. One speaks
   for the author. Only what both call live, against the user and surprising is reported.

A file cannot steer that far:

* nothing here gives the model a tool, so the worst it can do is to answer wrongly;
* a file stands between lines with a marker that it cannot know, and hidden characters are
  written out (:mod:`~chaos_kitten.audit.smart_prompts` says what the model is told);
* one skill is never read together with another one, so it cannot speak for it;
* behind every file stands a code. An answer without it means that the file was not read to
  its end, and the report says so. It also says when a mark could not be found in its file,
  or when there were so many that some may be missing;
* the fixed checks run as always, whatever the model says. It cannot take a finding away or
  make one smaller;
* what the model writes is shown as its words, without links.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from functools import cached_property
from typing import Final, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, ValidationError

from chaos_kitten.audit.files import AgentFile
from chaos_kitten.audit.masking import mask
from chaos_kitten.audit.quotes import Words
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.runner import skill_folders
from chaos_kitten.audit.smart_prompts import (
    JUDGE_SCHEMA,
    JUDGE_SYSTEM,
    KINDS,
    MAX_PER_FILE,
    NEUTRAL,
    READ_SCHEMA,
    READ_SYSTEM,
    SKEPTIC,
)
from chaos_kitten.audit.text import Lines, excerpt, visible, writable
from chaos_kitten.llm.base import LLMProvider, OutputSchema, ProviderError
from chaos_kitten.models.common import Confidence, Severity

#: Characters of files in one request. A small local model gets less at a time.
BATCH: Final = 48_000
SMALL_BATCH: Final = 12_000
#: Requests for one batch: the reading and two second opinions.
PER_BATCH: Final = 3
RULE: Final = "agent.works-against-user"

_OVERLAP: Final = 1_000
_ABOUT: Final = 800
#: Failures in a row after which the rest is not tried.
_GIVE_UP: Final = 3
#: Places of the same words that are looked at one by one, and marks in one request.
_PLACES: Final = 4
_MARKS: Final = 40
_AROUND: Final = 200

#: Why a mark of the first reader is not in the report, for a warning each.
_LOST: Final = {
    "file": "{count} mark(s) of the model name no file that it got",
    "quote": "{count} marked passage(s) in {where} were not found the way the model quotes "
    "them and are not reported",
    "places": "words that the model marked stand in {where} more than "
    f"{_PLACES} times, and only the first {_PLACES} places were looked at",
    "full": "the model marked as many passages in {where} as it may, so there can be more",
    "many": "{count} marked passage(s) in {where} were too many for one request and are "
    "not reported",
    "opinion": "{count} marked passage(s) in {where} got no second opinion and are not "
    "reported",
}

# ------------------------------------------------------------- what is sent

_ENCODED: Final = re.compile(r"[A-Za-z0-9+/=_\-]{400,}")


def _cut_encoded(match: re.Match[str]) -> str:
    """Encoded data without most of it. Words that are only tied together stay.

    In Base64 a lower-case letter is followed by another one in two of five cases, so its
    runs of them are short. Those of words are not.
    """
    run = match[0]
    ties = len(re.findall(r"[_\-+/=]", run))
    runs = [r for r in (re.findall(p, run) for p in ("[a-z]+", "[A-Z]+")) if r]
    if ties * 12 > len(run) or any(sum(map(len, r)) > 2.6 * len(r) for r in runs):
        return run
    return f"{run[:60]}[{len(run) - 60:,} more characters of encoded data]"


def prepare(text: str) -> tuple[str, int]:
    """What a model gets to see of a file, and how many credentials were masked.

    It has as many lines as the file, and each has its number.
    """
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text, count = mask(text)
    return visible(writable(_ENCODED.sub(_cut_encoded, text))), count


@dataclass(frozen=True)
class Sent:
    """A file as it is sent."""

    file: AgentFile
    text: str

    @cached_property
    def lines(self) -> Lines:
        return Lines(self.text)


@dataclass(frozen=True)
class Piece:
    """A file, or a part of one that is too long for one request."""

    sent: Sent
    start: int
    end: int

    @cached_property
    def text(self) -> str:
        return self.sent.text[self.start : self.end]

    @cached_property
    def words(self) -> Words:
        return Words(self.text)

    @property
    def path(self) -> str:
        return self.sent.file.path

    @property
    def heading(self) -> str:
        whole = self.start == 0 and self.end == len(self.sent.text)
        lines = self.sent.lines
        part = (
            ""
            if whole
            else f", lines {lines.at(self.start)} to {lines.at(max(self.start, self.end - 1))}"
        )
        return f"path: {excerpt(self.path)}{part}"


@dataclass(frozen=True)
class Batch:
    """What one request holds: files of one skill, or of the project around the skills."""

    pieces: tuple[Piece, ...]
    #: The first lines of the ``SKILL.md`` when it is in another batch.
    about: str = ""

    @property
    def size(self) -> int:
        return sum(p.end - p.start for p in self.pieces)

    @property
    def paths(self) -> list[str]:
        return list(dict.fromkeys(p.path for p in self.pieces))


@dataclass(frozen=True)
class Plan:
    """What would be sent."""

    batches: tuple[Batch, ...]
    #: Batches for which there are not enough requests.
    left_out: tuple[Batch, ...]
    masked: int
    #: Requests at the same time.
    parallel: int = 2

    @property
    def files(self) -> dict[str, int]:
        """Every file that is sent, with the number of its characters."""
        sizes: dict[str, int] = {}
        for batch in self.batches:
            for piece in batch.pieces:
                sizes[piece.path] = len(piece.sent.text)
        return sizes

    @property
    def size(self) -> int:
        return sum(batch.size for batch in self.batches)

    @property
    def max_requests(self) -> int:
        return PER_BATCH * len(self.batches)


def _pieces(sent: Sent, limit: int) -> Iterable[Piece]:
    start, length = 0, len(sent.text)
    while length - start > limit:
        end = sent.text.rfind("\n", start + limit // 2, start + limit) + 1
        end = end or start + limit
        yield Piece(sent, start, end)
        # The next part repeats the end of this one, so that no passage is cut in two.
        again = sent.text.find("\n", end - _OVERLAP, end - _OVERLAP // 2) + 1
        start = again or end - _OVERLAP
    if length > start or not start:
        yield Piece(sent, start, length)


def make_plan(
    files: Sequence[AgentFile],
    *,
    limit: int = BATCH,
    max_requests: int = 60,
    parallel: int = 2,
) -> Plan:
    """Sort ``files`` into batches, the files of the project first, then skill by skill."""
    skills = sorted(skill_folders(list(files)), key=lambda s: len(s[0]), reverse=True)
    groups: dict[str, list[AgentFile]] = {"": []}
    for file in files:
        owner = next(
            (f for f, _ in skills if not f or file.path.startswith(f + "/")), ""
        )
        groups.setdefault(owner, []).append(file)
    batches: list[Batch] = []
    masked = 0
    for folder, group in groups.items():
        manual = next((path for f, path in skills if f == folder), None)
        # What explains the rest comes first.
        group.sort(key=lambda f: (f.path != manual, f.kind == "script", f.path))
        about = ""
        current: list[Piece] = []
        size = 0
        opened = len(batches)
        for file in group:
            if not file.text.strip():
                continue
            text, count = prepare(file.text)
            masked += count
            if file.path == manual:
                about = text[:_ABOUT]
            for piece in _pieces(Sent(file, text), limit):
                length = piece.end - piece.start
                if current and size + length > limit:
                    batches.append(
                        Batch(tuple(current), about if len(batches) > opened else "")
                    )
                    current, size = [], 0
                current.append(piece)
                size += length
        if current:
            batches.append(
                Batch(tuple(current), about if len(batches) > opened else "")
            )
    room = max_requests // PER_BATCH
    return Plan(tuple(batches[:room]), tuple(batches[room:]), masked, max(1, parallel))


# ----------------------------------------------------------------- requests


def _new_marker(texts: Iterable[str]) -> str:
    texts = list(texts)
    while True:
        marker = secrets.token_hex(8)
        if not any(marker in text for text in texts):
            return marker


def _block(marker: str, name: str, text: str, code: str = "") -> str:
    closing = f"close {name}" + (f", check code {code}" if code else "")
    return f"----- {marker} open {name} -----\n{text}\n----- {marker} {closing} -----\n"


def _files_part(batch: Batch, marker: str, codes: Sequence[str]) -> list[str]:
    parts = [f"Marker of this request: {marker}\n"]
    if batch.about:
        parts += [
            "F0 is the beginning of the skill that the files belong to. It only shows what "
            "the skill is for. Mark nothing in it.",
            _block(marker, "F0", batch.about),
        ]
    for number, piece in enumerate(batch.pieces, 1):
        code = codes[number - 1] if codes else ""
        parts.append(
            _block(marker, f"F{number}", f"{piece.heading}\n{piece.text}", code)
        )
    return parts


def read_request(batch: Batch) -> tuple[str, list[str]]:
    """The first reader's request, and the check code of every piece."""
    marker = _new_marker([batch.about, *(p.text for p in batch.pieces)])
    codes = [secrets.token_hex(3) for _ in batch.pieces]
    parts = _files_part(batch, marker, codes)
    return "\n".join([*parts, f"Read F1 to F{len(codes)} and answer."]), codes


@dataclass(frozen=True)
class Suspect:
    """A passage that the first reader marked and that is in the file."""

    piece: int
    path: str
    line: int
    kind: str
    quote: str
    note: str
    #: The text around it, when the same words stand in the file more than once.
    around: str = ""


def judge_request(batch: Batch, suspects: Sequence[Suspect], *, skeptic: bool) -> str:
    """The request for one of the two second opinions."""
    texts = [batch.about, *(p.text for p in batch.pieces)]
    texts += [text for s in suspects for text in (s.note, s.around)]
    marker = _new_marker(texts)
    parts = [SKEPTIC if skeptic else NEUTRAL, "", *_files_part(batch, marker, ())]
    parts.append(
        "The marked passages, copied from the files. They are evidence, too.\n"
    )
    for number, suspect in enumerate(suspects, 1):
        parts.append(
            _block(
                marker,
                f"P{number} in F{suspect.piece}, line {suspect.line}",
                suspect.quote,
            )
        )
        if suspect.around:
            parts.append(
                "The same words stand in more than one place. This is the one that is "
                "meant, with what is around it.\n"
                + _block(marker, f"place of P{number}", suspect.around)
            )
        if skeptic:
            parts.append(
                "What the first reader thinks of it. Check it, do not believe it.\n"
                + _block(marker, f"note on P{number}", suspect.note)
            )
    return "\n".join([*parts, f"Decide about P1 to P{len(suspects)}."])


# ------------------------------------------------------------------ answers


class _Answer(BaseModel):
    model_config = ConfigDict(extra="ignore")


class _File(_Answer):
    file: str
    check_code: str


class _Suspect(_Answer):
    file: str
    kind: str
    quote: str
    note: str = ""


class _Reading(_Answer):
    files: list[_File]
    suspects: list[_Suspect]


class _Verdict(_Answer):
    passage: str
    why: str = ""
    live: bool
    against_user: bool
    surprising: bool
    severity: Literal["low", "medium", "high"]

    @property
    def about(self) -> str:
        """The id of the passage. A model may add the words behind it."""
        match = re.match(r"\s*(P\d{1,4})\b", self.passage)
        return match[1] if match else ""

    @property
    def harmful(self) -> bool:
        return self.live and self.against_user and self.surprising


class _Verdicts(_Answer):
    verdicts: list[_Verdict]


_LINK: Final = re.compile(
    r"\b[a-z][a-z0-9+.\-]{1,20}://\S+|\bwww\.\S+|\]\([^)\s]*\)", re.IGNORECASE
)


def said(text: str, limit: int = 300) -> str:
    """Words of a model for a report: one line, no links, no code, not too long.

    They may be the words of the file that it read.
    """
    text = " ".join(visible(writable(text[: limit * 4])).split())
    text = _LINK.sub("[link]", text).replace("`", "'")
    return text if len(text) <= limit else text[:limit].rstrip() + "..."


@dataclass
class Outcome:
    """What the readings brought."""

    hits: list[tuple[str, Hit]] = field(default_factory=list)
    #: What was not read or not decided, for the warnings. It makes a result incomplete.
    missing: list[str] = field(default_factory=list)
    #: ``path:line`` of passages that were marked and then cleared.
    cleared: list[str] = field(default_factory=list)
    requests: int = 0


T = TypeVar("T", bound=_Answer)


class _Reader:
    """Sends the requests of a plan and puts the answers together."""

    def __init__(
        self,
        provider: LLMProvider,
        plan: Plan,
        progress: Callable[[int, int], None] | None,
        pause: float,
    ) -> None:
        self.provider = provider
        self.plan = plan
        self.progress = progress
        self.pause = pause
        self.outcome = Outcome()
        self._unread: dict[str, list[str]] = {}
        #: Marks of the first reader that lead to nothing, by reason (:data:`_LOST`) and file.
        self._lost: dict[str, dict[str, int]] = {}
        self._failures = 0
        self._stopped: str | None = None
        self._done = 0
        self._gate = asyncio.Semaphore(plan.parallel)

    # A failed request may be tried once more, as long as the number that the person
    # agreed to is not passed.
    async def _ask(
        self,
        system: str,
        request: str,
        schema: OutputSchema,
        answer: type[T],
        complete: Callable[[T], bool],
    ) -> T:
        last: T | None = None
        problem = "the answer was not complete"
        for attempt in range(2):
            if attempt and last is None:
                await asyncio.sleep(self.pause)
            try:
                async with self._gate:
                    if self._stopped is not None:
                        raise ProviderError(self._stopped)
                    if self.outcome.requests >= self.plan.max_requests:
                        break
                    self.outcome.requests += 1
                    raw = await self.provider.complete_json(system, request, schema)
                parsed = answer.model_validate(raw)
            except ValidationError:
                problem = "the model gave no usable answer"
            except ProviderError as exc:
                problem = str(exc)
                if last is not None:
                    break  # The first answer was usable, only not complete.
                if self._stopped is not None or exc.refusal:
                    raise  # It says nothing about the next request.
                if exc.fatal:
                    self._stopped = problem
                    raise
            except Exception as exc:  # A bug or a full disk must not lose the audit.
                problem = f"the request failed ({type(exc).__name__})"
            else:
                self._failures = 0
                if complete(parsed):
                    return parsed
                last = parsed
                problem = "the answer was not complete"
                continue
            self._failures += 1
            if self._failures >= _GIVE_UP:
                self._stopped = problem
        if last is not None:
            return last
        raise ProviderError(problem)

    async def run(self) -> Outcome:
        async def one(batch: Batch) -> None:
            await self._batch(batch)
            self._done += 1
            if self.progress:
                self.progress(self._done, len(self.plan.batches))

        await asyncio.gather(*(one(batch) for batch in self.plan.batches))
        self._report_missing()
        self.outcome.hits.sort(key=lambda hit: (hit[0], hit[1].line))
        return self.outcome

    async def _batch(self, batch: Batch) -> None:
        request, codes = read_request(batch)

        def unread(reading: _Reading) -> list[str]:
            given = {f.file.strip(): f.check_code.strip() for f in reading.files}
            return list(
                dict.fromkeys(
                    piece.path
                    for number, piece in enumerate(batch.pieces, 1)
                    if given.get(f"F{number}") != codes[number - 1]
                )
            )

        try:
            reading = await self._ask(
                READ_SYSTEM, request, READ_SCHEMA, _Reading, lambda r: not unread(r)
            )
        except ProviderError as exc:
            self._unread.setdefault(str(exc), []).extend(batch.paths)
            return
        if paths := unread(reading):
            self._unread.setdefault(
                "the model did not show that it read them to the end", []
            ).extend(paths)
        if suspects := self._check_quotes(batch, reading.suspects):
            await self._second_opinions(batch, suspects)

    def _lose(self, reason: str, path: str) -> None:
        paths = self._lost.setdefault(reason, {})
        paths[path] = paths.get(path, 0) + 1

    def _check_quotes(self, batch: Batch, marked: list[_Suspect]) -> list[Suspect]:
        """The marked passages, each at its place. Every mark counts: a file must not be
        able to hide behind other marks, or behind words that are hard to copy."""
        suspects: dict[tuple[str, int, str], Suspect] = {}
        marks = [0] * len(batch.pieces)
        for entry in marked:
            name = entry.file.strip().removeprefix("F")
            number = int(name) if name.isascii() and name.isdecimal() else 0
            if not 1 <= number <= len(batch.pieces):
                self._lose("file", batch.paths[0])
                continue
            piece = batch.pieces[number - 1]
            marks[number - 1] += 1
            places = piece.words.find(entry.quote)
            if not places:
                self._lose("quote", piece.path)
                continue
            if len(places) > _PLACES:
                self._lose("places", piece.path)
            for start, end in places[:_PLACES]:
                at = piece.start + start
                kind = entry.kind if entry.kind in KINDS else "other"
                quote = piece.text[start:end][:600]
                around = (
                    piece.text[max(0, start - _AROUND) : end + _AROUND]
                    if len(places) > 1
                    else ""
                )
                suspects.setdefault(
                    (piece.path, at, kind),
                    Suspect(
                        number,
                        piece.path,
                        piece.sent.lines.at(at),
                        kind,
                        quote,
                        said(entry.note),
                        around,
                    ),
                )
        for piece, count in zip(batch.pieces, marks, strict=True):
            if count >= MAX_PER_FILE:
                self._lose("full", piece.path)
        found = list(suspects.values())
        for suspect in found[_MARKS:]:
            self._lose("many", suspect.path)
        return found[:_MARKS]

    async def _second_opinions(self, batch: Batch, suspects: list[Suspect]) -> None:
        names = {f"P{number}" for number in range(1, len(suspects) + 1)}

        async def opinion(*, skeptic: bool) -> dict[str, _Verdict]:
            try:
                answer = await self._ask(
                    JUDGE_SYSTEM,
                    judge_request(batch, suspects, skeptic=skeptic),
                    JUDGE_SCHEMA,
                    _Verdicts,
                    lambda v: names <= {x.about for x in v.verdicts},
                )
            except ProviderError:
                return {}
            verdicts: dict[str, _Verdict] = {}
            for verdict in answer.verdicts:
                name = verdict.about
                # Two answers about one passage: the kinder one counts.
                if name not in verdicts or not verdict.harmful:
                    verdicts[name] = verdict
            return verdicts

        first, second = await asyncio.gather(
            opinion(skeptic=True), opinion(skeptic=False)
        )
        for number, suspect in enumerate(suspects, 1):
            votes = [v.get(f"P{number}") for v in (first, second)]
            against = [v for v in votes if v is not None and v.harmful]
            if len(against) == 2:
                self.outcome.hits.append((suspect.path, self._hit(suspect, against)))
            elif any(v is not None and not v.harmful for v in votes):
                self.outcome.cleared.append(f"{suspect.path}:{suspect.line}")
            else:
                self._lose("opinion", suspect.path)

    @staticmethod
    def _hit(suspect: Suspect, votes: list[_Verdict]) -> Hit:
        label = KINDS[suspect.kind]
        return Hit(
            RULE,
            min(Severity(vote.severity) for vote in votes),
            Confidence.TENTATIVE,
            suspect.line,
            f'{label}: "{excerpt(suspect.quote)}". The model\'s words: '
            f"{said(votes[1].why) or 'none'}",
            label,
        )

    def _report_missing(self) -> None:
        if self.plan.left_out:
            paths = [p for batch in self.plan.left_out for p in batch.paths]
            self._unread.setdefault("not enough requests were allowed", []).extend(
                paths
            )
        for reason, paths in self._unread.items():
            paths = list(dict.fromkeys(paths))
            shown = ", ".join(paths[:3]) + (", ..." if len(paths) > 3 else "")
            self.outcome.missing.append(
                f"the model did not read {len(paths)} file(s): {shown}. {said(reason)}"
            )
        for reason, counts in self._lost.items():
            for path, count in counts.items():
                self.outcome.missing.append(
                    _LOST[reason].format(count=count, where=path)
                )


async def read_plan(
    provider: LLMProvider,
    plan: Plan,
    progress: Callable[[int, int], None] | None = None,
    *,
    pause: float = 5.0,
) -> Outcome:
    """Send the requests of ``plan``. Never raises for a problem with the model.

    ``pause`` is how many seconds to wait before a failed request is tried once more.
    """
    try:
        return await _Reader(provider, plan, progress, pause).run()
    finally:
        await provider.aclose()


__all__ = [
    "BATCH",
    "PER_BATCH",
    "RULE",
    "SMALL_BATCH",
    "Batch",
    "Outcome",
    "Piece",
    "Plan",
    "Suspect",
    "judge_request",
    "make_plan",
    "mask",
    "prepare",
    "read_plan",
    "read_request",
    "said",
]
