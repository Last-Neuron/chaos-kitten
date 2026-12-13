"""Reproducible differential oracle shared by the boolean SQL and NoSQL checks.

A true/false differential is evidence of injection only when it is
reproducible and cannot be explained by the target's own state changing
between two requests. One sample proves nothing: the request that exhausts an
hourly quota (429), a gateway hiccup (502/503/504) or an access token that
expires mid-scan (401) all look like a "false" branch. The helpers here
therefore

* never use a *noise* sample — no response, a transport/scope/safety error,
  or a status in :data:`NOISE_STATUSES` — and never accept a branch that
  diverges *into* 401/403 (auth failures and WAF blocks) unless the reference
  itself answers that way: such a pair is **inconclusive**, not negative;
* compare each branch with a *reference* (the benign baseline, or a benign
  control value) rather than only with each other;
* interleave the samples (``T1 F1 T2 F2``) and require the same verdict every
  round, then re-send the reference and require it unchanged — a quota or a
  token that runs out during the test breaks one of those and the pair is
  discarded.

Response bodies are compared after removing reflections of the injected
values, so an API that echoes its input is judged on what it *did*. The
comparison (:func:`body_similarity`) is linear-time on capped input, so a
hostile target cannot stall the scan with huge or repetitive bodies.
"""

from __future__ import annotations

import html
import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Final, Literal
from urllib.parse import quote, quote_plus

from chaos_kitten.detection.base import CheckContext
from chaos_kitten.models.http import ErrorKind, Exchange, RequestSpec

#: Statuses that describe the infrastructure or a quota rather than the
#: application's answer to the query: never a "false" branch.
NOISE_STATUSES: Final[frozenset[int]] = frozenset({407, 408, 425, 429, 502, 503, 504})
#: Auth failures / WAF blocks: usable only when the reference answers the same.
AUTH_STATUSES: Final[frozenset[int]] = frozenset({401, 403})

#: Two bodies at least this similar are "the same answer".
SAME_RATIO: Final = 0.95
#: Two bodies below this similarity are "a different answer".
DIFFERENT_RATIO: Final = 0.90
#: Interleaved rounds required before a differential counts.
ROUNDS: Final = 2

Mode = Literal["true_matches_reference", "false_matches_reference"]


class Outcome(Enum):
    CONFIRMED = "confirmed"
    NEGATIVE = "negative"
    INCONCLUSIVE = "inconclusive"


@dataclass
class DifferentialResult:
    outcome: Outcome
    #: The first round's (true, false) exchanges plus the reference, for evidence.
    exchanges: list[Exchange] = field(default_factory=list)


def usable(exchange: Exchange | None) -> bool:
    """Whether ``exchange`` is a real application answer (not noise)."""
    if exchange is None or exchange.response is None:
        return False
    if exchange.error_kind != ErrorKind.NONE:
        return False
    return exchange.response.status not in NOISE_STATUSES


def strip_reflections(text: str, values: Sequence[str]) -> str:
    """``text`` with every (raw / JSON / HTML / URL-encoded) copy of ``values`` removed."""
    for value in values:
        if not value:
            continue
        variants = {
            value,
            json.dumps(value)[1:-1],
            json.dumps(value, ensure_ascii=False)[1:-1],
            json.dumps(value)[1:-1].replace("/", "\\/"),
            html.escape(value),
            html.escape(value, quote=False),
            value.replace("'", "&#39;"),
            quote(value, safe=""),
            quote_plus(value),
        }
        for variant in sorted(variants, key=len, reverse=True):
            if variant:
                text = text.replace(variant, "")
    return text


def _body(exchange: Exchange, strip: Sequence[str]) -> str:
    assert exchange.response is not None
    return strip_reflections(exchange.response.body or "", strip)


#: Characters of each body compared (head); bounds the work per comparison.
COMPARE_CAP: Final = 64 * 1024
_TOKEN_RE: Final = re.compile(r"\w+|[^\w\s]")


def body_similarity(a: str, b: str) -> float:
    """Similarity of two response bodies in ``[0, 1]``, in linear time.

    The Dice coefficient of the two token multisets (words, numbers and
    punctuation; whitespace ignored) over the first :data:`COMPARE_CAP`
    characters. A record present vs absent, an error vs a result, or a
    different object changes many tokens; a timestamp or an id barely moves
    the score. Unlike :class:`difflib.SequenceMatcher` it cannot go quadratic
    on repetitive input.
    """
    if a == b:
        return 1.0
    ta = Counter(_TOKEN_RE.findall(a[:COMPARE_CAP]))
    tb = Counter(_TOKEN_RE.findall(b[:COMPARE_CAP]))
    total = sum(ta.values()) + sum(tb.values())
    if total == 0:
        return 1.0
    return 2.0 * sum((ta & tb).values()) / total


def _ratio(a: str, b: str) -> float:
    return body_similarity(a, b)


def _is_success(status: int) -> bool:
    return 200 <= status < 300


@dataclass(frozen=True)
class Sample:
    """One response with the injected values whose reflections are ignored."""

    exchange: Exchange
    strip: tuple[str, ...] = ()

    @property
    def status(self) -> int:
        assert self.exchange.response is not None
        return self.exchange.response.status

    def text(self) -> str:
        return _body(self.exchange, self.strip)


def same_answer(sample: Sample, reference: Sample) -> bool:
    """``sample`` answers like ``reference`` (same status; same body when 2xx)."""
    if sample.status != reference.status:
        return False
    if not _is_success(sample.status):
        return True
    return _ratio(sample.text(), reference.text()) >= SAME_RATIO


def different_answer(sample: Sample, reference: Sample, other: Sample) -> bool | None:
    """``sample`` answers differently from ``reference`` (``None`` = inconclusive).

    A status change into 401/403 that the reference does not share is never
    evidence (token expiry, WAF); same-status answers must differ in body from
    both the reference and the ``other`` branch.
    """
    if sample.status in AUTH_STATUSES and reference.status != sample.status:
        return None
    if sample.status != reference.status:
        return True
    if not _is_success(sample.status):
        return False
    text = sample.text()
    return (
        _ratio(text, reference.text()) < DIFFERENT_RATIO
        and _ratio(text, other.text()) < DIFFERENT_RATIO
    )


def _round_verdict(mode: Mode, true_s: Sample, false_s: Sample, ref: Sample) -> Outcome:
    if mode == "true_matches_reference":
        # AND-style: the tautology leaves the query unchanged, the
        # contradiction changes the answer.
        if not same_answer(true_s, ref):
            return Outcome.NEGATIVE
        verdict = different_answer(false_s, ref, true_s)
    else:
        # OR-style / operator injection: the contradiction answers like a
        # benign non-matching value, the tautology *succeeds* differently.
        if not same_answer(false_s, ref):
            return Outcome.NEGATIVE
        if not _is_success(true_s.status):
            return Outcome.NEGATIVE
        verdict = different_answer(true_s, ref, false_s)
    if verdict is None:
        return Outcome.INCONCLUSIVE
    return Outcome.CONFIRMED if verdict else Outcome.NEGATIVE


async def confirm_differential(
    ctx: CheckContext,
    *,
    mode: Mode,
    reference: Exchange,
    reference_spec: RequestSpec,
    true_spec: RequestSpec,
    false_spec: RequestSpec,
    true_strip: Sequence[str] = (),
    false_strip: Sequence[str] = (),
    reference_strip: Sequence[str] = (),
    rounds: int = ROUNDS,
) -> DifferentialResult:
    """Send ``rounds`` interleaved true/false samples and judge them against ``reference``.

    Stops at the first negative/inconclusive round (a negative first round is
    the common case and costs two requests). A positive verdict additionally
    requires the reference to answer the same afterwards.
    """
    if not usable(reference):
        return DifferentialResult(Outcome.INCONCLUSIVE)
    ref = Sample(reference, tuple(reference_strip))
    first: list[Exchange] = []
    for _ in range(max(1, rounds)):
        true_ex = await ctx.send(true_spec)
        false_ex = await ctx.send(false_spec)
        if not usable(true_ex) or not usable(false_ex):
            return DifferentialResult(Outcome.INCONCLUSIVE)
        verdict = _round_verdict(
            mode, Sample(true_ex, tuple(true_strip)), Sample(false_ex, tuple(false_strip)), ref
        )
        if verdict is not Outcome.CONFIRMED:
            return DifferentialResult(verdict)
        if not first:
            first = [true_ex, false_ex]
    after = await ctx.send(reference_spec)
    if not usable(after):
        return DifferentialResult(Outcome.INCONCLUSIVE)
    if not same_answer(Sample(after, tuple(reference_strip)), ref):
        return DifferentialResult(Outcome.INCONCLUSIVE)
    return DifferentialResult(Outcome.CONFIRMED, [*first, reference])


def stable_reference(first: Exchange | None, second: Exchange) -> bool:
    """Whether two answers to the same benign request agree (status and body)."""
    if not usable(first) or not usable(second):
        return False
    assert first is not None and first.response is not None and second.response is not None
    if first.response.status != second.response.status:
        return False
    return _ratio(first.response.body or "", second.response.body or "") >= SAME_RATIO


__all__ = [
    "AUTH_STATUSES",
    "COMPARE_CAP",
    "NOISE_STATUSES",
    "DifferentialResult",
    "Outcome",
    "Sample",
    "body_similarity",
    "confirm_differential",
    "different_answer",
    "same_answer",
    "stable_reference",
    "strip_reflections",
    "usable",
]
