"""Finding de-duplication and merging."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from chaos_kitten.engine.findings import (
    MAX_EXCHANGES_PER_FINDING,
    MAX_MATCHED_PER_FINDING,
    MAX_STORED_BODY_CHARS,
    FindingSet,
    bound_body,
    cap_evidence,
    merge_findings,
)
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.http import Exchange, RequestSpec, ResponseRecord

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _exchange(n: int) -> Exchange:
    return Exchange(id=f"x{n}", spec=RequestSpec(method="GET", path=f"/p{n}"))


def _finding(
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.FIRM,
    *,
    exchanges: tuple[int, ...] = (),
    matched: tuple[str, ...] = (),
    **kw: Any,
) -> Finding:
    data: dict[str, Any] = {
        "rule_id": "sqli.error",
        "title": "SQLi",
        "category": "injection",
        "severity": severity,
        "confidence": confidence,
        "method": "GET",
        "path": "/items",
        "parameter": "q",
        "location": ParamLocation.QUERY,
        "evidence": Evidence(
            summary=f"{severity.value}/{confidence.value}",
            matched=list(matched),
            exchanges=[_exchange(n) for n in exchanges],
        ),
        "detected_at": T0,
    }
    data.update(kw)
    return Finding(**data)


def test_same_issue_has_the_same_id() -> None:
    assert _finding().id == _finding(Severity.HIGH, payload="other").id
    assert _finding().id != _finding(parameter="other").id


def test_merge_keeps_the_strongest_and_unions_evidence() -> None:
    weak = _finding(
        Severity.LOW,
        Confidence.TENTATIVE,
        exchanges=(1, 2),
        matched=("a",),
        tags=["x"],
        cwe=["CWE-89"],
    )
    strong = _finding(
        Severity.HIGH,
        Confidence.CERTAIN,
        exchanges=(2, 3, 4),
        matched=("b", "a"),
        tags=["y"],
        detected_at=T0 + timedelta(seconds=5),
        description="strong one",
    )
    merged = merge_findings(weak, strong)
    assert merged.id == weak.id
    assert merged.severity is Severity.HIGH and merged.confidence is Confidence.CERTAIN
    assert merged.description == "strong one"  # primary = the stronger finding
    ids = [e.id for e in merged.evidence.exchanges]
    assert len(ids) == MAX_EXCHANGES_PER_FINDING and len(set(ids)) == len(ids)
    assert ids[0] == "x2"  # the stronger finding's exchanges come first
    assert set(merged.evidence.matched) == {"a", "b"}
    assert set(merged.tags) == {"x", "y"}
    assert merged.cwe == ["CWE-89"]
    assert merged.detected_at == T0  # first detection time is kept


def test_merge_is_order_independent_for_severity_and_confidence() -> None:
    a = _finding(Severity.HIGH, Confidence.TENTATIVE)
    b = _finding(Severity.LOW, Confidence.CERTAIN)
    for merged in (merge_findings(a, b), merge_findings(b, a)):
        assert merged.severity is Severity.HIGH
        assert merged.confidence is Confidence.CERTAIN


def test_cap_evidence() -> None:
    finding = _finding(
        exchanges=tuple(range(10)), matched=tuple(f"m{i}" for i in range(50))
    )
    capped = cap_evidence(finding)
    assert len(capped.evidence.exchanges) == MAX_EXCHANGES_PER_FINDING
    assert len(capped.evidence.matched) == MAX_MATCHED_PER_FINDING
    small = _finding(exchanges=(1,))
    assert cap_evidence(small) == small


def test_finding_set_add_replace_and_order() -> None:
    findings = FindingSet()
    first, new = findings.add(_finding())
    assert new and len(findings) == 1
    merged, new = findings.add(_finding(Severity.CRITICAL, exchanges=tuple(range(9))))
    assert not new and merged.severity is Severity.CRITICAL
    assert len(merged.evidence.exchanges) == MAX_EXCHANGES_PER_FINDING
    other, new = findings.add(_finding(parameter="name"))
    assert new
    assert [f.id for f in findings] == [first.id, other.id]  # first-seen order
    assert first.id in findings and "nope" not in findings
    findings.replace(merged.model_copy(update={"description": "triaged"}))
    assert findings.get(first.id) is not None
    assert findings.get(first.id).description == "triaged"  # type: ignore[union-attr]
    findings.replace(_finding(parameter="never-added"))  # unknown ids are ignored
    assert len(findings) == 2
    assert findings.values() == list(findings)


def test_finding_set_scrubs_lone_surrogates() -> None:
    """Stored findings always serialize (lone surrogates become visible escapes)."""
    findings = FindingSet()
    hostile = _finding(payload="ck\ud800", matched=("a\udfff",), exchanges=(1,))
    stored, is_new = findings.add(hostile)
    assert is_new
    stored.model_dump_json()  # must not raise
    assert stored.payload == "ck\\ud800"
    assert stored.evidence.matched == ["a\\udfff"]
    assert stored.id == hostile.id
    clean = _finding(payload="plain")
    assert findings.add(clean)[0].payload == "ck\\ud800"  # merged into the first
    findings.replace(hostile.model_copy(update={"title": "T\ud800"}))
    replaced = findings.get(hostile.id)
    assert replaced is not None and replaced.title == "T\\ud800"


# ------------------------------------------------------- stored body bound


def _big_exchange(n: int, body: str) -> Exchange:
    return Exchange(
        id=f"big{n}",
        spec=RequestSpec(method="GET", path="/items"),
        response=ResponseRecord(
            status=200,
            headers=[("content-type", "text/html")],
            body=body,
            body_size=len(body),
        ),
    )


def test_bound_body_keeps_head_and_focus_windows() -> None:
    payload = "<svg/onload=ck1337>"
    filler = "x" * 1_000_000
    body = "<html>HEAD" + filler + payload + filler + "near-the-end ERROR 42" + "y" * 5
    bounded = bound_body(body, ["ERROR 42", payload, "x"])  # "x" is too short
    assert len(bounded) <= MAX_STORED_BODY_CHARS
    assert bounded.startswith("<html>HEAD")
    assert payload in bounded and "ERROR 42" in bounded
    assert "characters not stored] …" in bounded
    assert bounded.count("characters not stored] …") == 2  # two cuts
    assert bounded.endswith("ERROR 42yyyyy")  # the window reaches the end
    assert bound_body(bounded, [payload]) == bounded  # idempotent
    assert bound_body("small", [payload]) == "small"


def test_bound_body_without_focus_keeps_the_head() -> None:
    body = "a" * (MAX_STORED_BODY_CHARS * 3)
    bounded = bound_body(body)
    assert len(bounded) <= MAX_STORED_BODY_CHARS
    kept = MAX_STORED_BODY_CHARS - 64
    assert (
        bounded == "a" * kept + f"\n… [{len(body) - kept:,} characters not stored] …\n"
    )


def test_finding_set_stores_bounded_bodies() -> None:
    """A target answering with megabytes cannot inflate the stored evidence."""
    payload = "'\"><script>ck1337</script>"
    body = "<p>" + "lorem ipsum " * 200_000 + payload + "</p>" + "z" * 500_000
    finding = _finding(
        payload=payload,
        matched=("ck1337",),
        evidence=Evidence(
            summary="reflected",
            matched=["ck1337"],
            exchanges=[_big_exchange(1, body)],
            baseline=_big_exchange(0, "b" * 2_000_000),
        ),
    )
    findings = FindingSet()
    stored, _ = findings.add(finding)
    response = stored.evidence.exchanges[0].response
    assert response is not None
    assert response.body_truncated and response.body_size == len(body)
    assert len(response.body) <= MAX_STORED_BODY_CHARS and payload in response.body
    baseline = stored.evidence.baseline
    assert baseline is not None and baseline.response is not None
    assert len(baseline.response.body) <= MAX_STORED_BODY_CHARS
    assert baseline.response.body_truncated
    assert len(stored.model_dump_json()) < 3 * MAX_STORED_BODY_CHARS
    # The caller's finding (what detection saw) is untouched.
    assert finding.evidence.exchanges[0].response is not None
    assert finding.evidence.exchanges[0].response.body == body
    # Merges and replacements stay bounded.
    merged, _ = findings.add(
        finding.model_copy(
            update={
                "severity": Severity.CRITICAL,
                "evidence": Evidence(
                    summary="again", exchanges=[_big_exchange(2, body + "!")]
                ),
            }
        )
    )
    assert all(
        e.response is not None and len(e.response.body) <= MAX_STORED_BODY_CHARS
        for e in merged.evidence.exchanges
    )
    replaced = findings.replace(finding.model_copy(update={"description": "triaged"}))
    assert replaced.evidence.exchanges[0].response is not None
    assert len(replaced.evidence.exchanges[0].response.body) <= MAX_STORED_BODY_CHARS
    assert findings.get(finding.id) == replaced
