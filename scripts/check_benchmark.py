#!/usr/bin/env python3
"""Score a Chaos Kitten JSON report against the demo lab's ground truth.

Usage::

    python scripts/check_benchmark.py chaos-kitten-reports/chaos-kitten-report.json \
        [chaos_kitten/demo/expected_findings.yaml] [--markdown "$GITHUB_STEP_SUMMARY"]
    python scripts/check_benchmark.py --self-test

The report is ``ScanResult.model_dump(mode="json")`` (the ``json`` report format).
The matching rules are documented at the top of ``expected_findings.yaml``:

* every entry of ``expected_findings`` must be satisfied by at least one finding
  (rule, endpoint, parameter/location when given, severity >= min_severity,
  confidence >= min_confidence);
* no finding may sit on a ``safe_endpoints`` entry unless its rule id matches
  ``safe_endpoint_policy.allowed_rule_patterns`` (host-wide passive issues);
* other findings are tolerated; those not covered by ``optional_findings``
  (rule, endpoint and, when given, ``max_severity``) are listed separately.

Prints a Markdown benchmark table and exits 0 (pass), 1 (benchmark failed) or
2 (bad input). Deliberately independent of the ``chaos_kitten`` package so it
can score any report with the same JSON shape.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import yaml

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_RANK = {"tentative": 0, "firm": 1, "certain": 2}

Finding = Mapping[str, Any]


class InputError(Exception):
    """The report or the expectations file is unusable (exit code 2)."""


# ----------------------------------------------------------------------------- matching


def _norm_param(value: Any) -> str | None:
    """'/username' -> 'username', '/a/b' -> 'a.b'; None stays None."""
    if value is None:
        return None
    text = str(value).strip()
    if text.startswith("/"):
        parts = [p.replace("~1", "/").replace("~0", "~") for p in text[1:].split("/")]
        text = ".".join(parts)
    return text


def _lower(value: Any) -> str | None:
    return None if value is None else str(value).strip().lower()


def rule_matches(rule_id: str, category: str | None, patterns: Iterable[str]) -> bool:
    rid = rule_id.lower()
    if category:
        cat = category.lower()
        if rid == cat or rid.startswith(cat + "."):
            return True
    return any(fnmatch.fnmatchcase(rid, p.lower()) for p in patterns)


def endpoint_matches(finding: Finding, method: str | None, path: str | None) -> bool:
    if method is None and path is None:  # host-wide expectation
        return True
    if method is not None and _lower(finding.get("method")) != method.lower():
        return False
    return path is None or finding.get("path") == path


def _severity(finding: Finding) -> int:
    return SEVERITY_RANK.get(str(finding.get("severity", "")).lower(), -1)


def optional_covers(finding: Finding, optional: Mapping[str, Any]) -> bool:
    """Whether an ``optional_findings`` entry tolerates ``finding``.

    The rule and endpoint must match, and a finding above the entry's
    ``max_severity`` (e.g. ``info`` for a public endpoint) is not covered.
    """
    if not rule_matches(
        str(finding.get("rule_id", "")), None, optional.get("rule_patterns") or ()
    ):
        return False
    if not endpoint_matches(finding, optional.get("method"), optional.get("path")):
        return False
    cap = optional.get("max_severity")
    return cap is None or _severity(finding) <= SEVERITY_RANK[str(cap).lower()]


def finding_satisfies(finding: Finding, exp: Mapping[str, Any]) -> bool:
    if not rule_matches(
        str(finding.get("rule_id", "")),
        exp.get("rule_category"),
        exp.get("rule_patterns") or (),
    ):
        return False
    if not endpoint_matches(finding, exp.get("method"), exp.get("path")):
        return False
    if exp.get("parameter") is not None and _norm_param(
        finding.get("parameter")
    ) != _norm_param(exp["parameter"]):
        return False
    if exp.get("location") is not None and _lower(finding.get("location")) != _lower(
        exp["location"]
    ):
        return False
    if _severity(finding) < SEVERITY_RANK[str(exp.get("min_severity", "info")).lower()]:
        return False
    conf = CONFIDENCE_RANK.get(str(finding.get("confidence", "")).lower(), -1)
    return conf >= CONFIDENCE_RANK[str(exp.get("min_confidence", "tentative")).lower()]


# ----------------------------------------------------------------------------- scoring


@dataclass
class ExpectationResult:
    exp: Mapping[str, Any]
    matches: list[Finding]
    waived: bool = False

    @property
    def ok(self) -> bool:
        return bool(self.matches) or self.waived


@dataclass
class BenchmarkResult:
    status: str
    total_findings: int
    expectations: list[ExpectationResult]
    false_positives: list[Finding]
    unexpected: list[Finding]
    problems: list[str] = field(default_factory=list)
    requests_sent: int | None = None
    duration_s: float | None = None

    @property
    def missing(self) -> list[ExpectationResult]:
        return [r for r in self.expectations if not r.ok]

    @property
    def passed(self) -> bool:
        return not self.missing and not self.false_positives and not self.problems


def _findings(report: Mapping[str, Any]) -> list[Finding]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise InputError("report has no 'findings' list (is it the JSON report?)")
    return [f for f in findings if isinstance(f, Mapping)]


def evaluate(
    report: Mapping[str, Any],
    expected: Mapping[str, Any],
    *,
    allow_missing: Sequence[str] = (),
    allow_incomplete: bool = False,
) -> BenchmarkResult:
    findings = _findings(report)
    exps = expected.get("expected_findings")
    if not isinstance(exps, list) or not exps:
        raise InputError("expectations file has no 'expected_findings' list")

    results = [
        ExpectationResult(
            exp=e,
            matches=[f for f in findings if finding_satisfies(f, e)],
            waived=str(e.get("id")) in allow_missing,
        )
        for e in exps
    ]

    policy = expected.get("safe_endpoint_policy") or {}
    allowed = [str(p) for p in policy.get("allowed_rule_patterns") or ()]
    safe = [
        (str(s.get("method", "")).upper(), s.get("path"))
        for s in expected.get("safe_endpoints") or ()
    ]
    false_positives = [
        f
        for f in findings
        if (str(f.get("method") or "").upper(), f.get("path")) in safe
        and not rule_matches(str(f.get("rule_id", "")), None, allowed)
    ]

    optional = expected.get("optional_findings") or []
    matched_ids = {id(f) for r in results for f in r.matches}
    fp_ids = {id(f) for f in false_positives}
    unexpected = [
        f
        for f in findings
        if id(f) not in matched_ids
        and id(f) not in fp_ids
        and not any(optional_covers(f, o) for o in optional)
    ]

    status = str(report.get("status", "unknown"))
    problems: list[str] = []
    if status != "completed" and not allow_incomplete:
        problems.append(f"scan status is {status!r}, expected 'completed'")
    raw_stats = report.get("stats")
    stats: Mapping[str, Any] = raw_stats if isinstance(raw_stats, Mapping) else {}
    sent, duration = stats.get("requests_sent"), stats.get("duration_s")
    return BenchmarkResult(
        status=status,
        total_findings=len(findings),
        expectations=results,
        false_positives=false_positives,
        unexpected=unexpected,
        problems=problems,
        requests_sent=sent if isinstance(sent, int) else None,
        duration_s=float(duration) if isinstance(duration, (int, float)) else None,
    )


# ----------------------------------------------------------------------------- output


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _describe(f: Finding) -> str:
    where = f"{f.get('method') or '*'} {f.get('path') or '*'}"
    param = f" `{f.get('parameter')}`" if f.get("parameter") else ""
    return (
        f"`{f.get('rule_id')}` {where}{param} "
        f"({f.get('severity')}/{f.get('confidence')})"
    )


def render_markdown(result: BenchmarkResult) -> str:
    found = sum(1 for r in result.expectations if r.matches)
    total = len(result.expectations)
    verdict = "PASS" if result.passed else "FAIL"
    lines = [
        f"## Chaos Kitten benchmark: {verdict}",
        "",
        f"Detected **{found}/{total}** expected vulnerabilities, "
        f"**{len(result.false_positives)}** false positive(s) on safe endpoints, "
        f"{result.total_findings} finding(s) in total, scan status `{result.status}`"
        + (
            f", {result.requests_sent} request(s) in {result.duration_s:.1f}s."
            if result.requests_sent is not None and result.duration_s is not None
            else "."
        ),
        "",
        "| Expected | Endpoint | Min | Result | Matched by |",
        "|---|---|---|---|---|",
    ]
    for r in result.expectations:
        e = r.exp
        endpoint = (
            f"{e.get('method')} {e.get('path')}"
            if e.get("method") or e.get("path")
            else "host-wide"
        )
        if e.get("parameter"):
            endpoint += f" `{e['parameter']}`"
        mark = "found" if r.matches else ("waived" if r.waived else "**MISSING**")
        lines.append(
            "| "
            + " | ".join(
                _cell(x)
                for x in (
                    f"{e.get('id')} (VULN-{int(e.get('vuln', 0)):02d})",
                    endpoint,
                    f"{e.get('min_severity')}/{e.get('min_confidence')}",
                    mark,
                    _describe(r.matches[0]) if r.matches else "",
                )
            )
            + " |"
        )
    if result.false_positives:
        lines += ["", "### False positives on safe endpoints", ""]
        lines += [f"- {_cell(_describe(f))}" for f in result.false_positives]
    if result.unexpected:
        lines += ["", "<details><summary>Other findings (tolerated)</summary>", ""]
        lines += [f"- {_cell(_describe(f))}" for f in result.unexpected]
        lines += ["", "</details>"]
    if result.problems:
        lines += ["", "### Problems", ""]
        lines += [f"- {p}" for p in result.problems]
    return "\n".join(lines) + "\n"


# ----------------------------------------------------------------------------- self-test


def self_test() -> int:
    expected = {
        "expected_findings": [
            {
                "id": "sqli-login",
                "vuln": 1,
                "rule_category": "sqli",
                "rule_patterns": ["sql_injection*"],
                "method": "POST",
                "path": "/api/login",
                "location": "body",
                "parameter": "username",
                "min_severity": "high",
                "min_confidence": "firm",
            },
            {
                "id": "cors",
                "vuln": 10,
                "rule_category": "cors",
                "method": None,
                "path": None,
                "min_severity": "high",
                "min_confidence": "firm",
            },
            {
                "id": "xss",
                "vuln": 3,
                "rule_category": "xss",
                "method": "GET",
                "path": "/api/greet",
                "min_severity": "medium",
                "min_confidence": "firm",
            },
        ],
        "optional_findings": [
            {
                "id": "banner",
                "rule_patterns": ["banner*"],
                "method": None,
                "path": None,
            },
            {
                "id": "public-config",
                "rule_patterns": ["auth*"],
                "method": "GET",
                "path": "/api/config",
                "max_severity": "info",
            },
        ],
        "safe_endpoints": [{"method": "GET", "path": "/api/health"}],
        "safe_endpoint_policy": {"allowed_rule_patterns": ["header*", "cors*"]},
    }

    def f(rule: str, method: str | None, path: str | None, **kw: Any) -> dict[str, Any]:
        return {
            "rule_id": rule,
            "method": method,
            "path": path,
            "severity": kw.get("severity", "high"),
            "confidence": kw.get("confidence", "firm"),
            "parameter": kw.get("parameter"),
            "location": kw.get("location"),
        }

    good = {
        "status": "completed",
        "stats": {"requests_sent": 517, "duration_s": 10.04},
        "findings": [
            f(
                "sqli.error",
                "POST",
                "/api/login",
                parameter="/username",
                location="body",
            ),
            f("cors.reflected_origin", "GET", "/api/health"),  # allowed on safe
            f("xss.reflected", "GET", "/api/greet", severity="medium"),
            f("banner.server", "GET", "/", severity="info"),
            f("auth.public", "GET", "/api/config", severity="info"),
        ],
    }
    bad = {
        "status": "incomplete",
        "findings": [
            # wrong parameter, too low confidence -> sqli missing
            f(
                "sqli.error",
                "POST",
                "/api/login",
                parameter="password",
                location="body",
            ),
            f(
                "sqli.boolean",
                "POST",
                "/api/login",
                parameter="username",
                confidence="tentative",
            ),
            f("cors.wildcard", "GET", "/", severity="info"),  # too low -> cors missing
            f("xss.reflected", "GET", "/api/greet"),
            f("sqli.error", "GET", "/api/health", parameter="q"),  # false positive
            f("auth.public", "GET", "/api/config", severity="high"),  # above max
        ],
    }
    checks: list[tuple[str, bool]] = []
    r1 = evaluate(good, expected)
    checks += [
        ("good report passes", r1.passed),
        ("host-wide cors matched on a safe endpoint", bool(r1.expectations[1].matches)),
        ("JSON pointer parameter normalised", bool(r1.expectations[0].matches)),
        ("optional findings not listed as unexpected", not r1.unexpected),
        (
            "requests and duration in the table",
            "517 request(s) in 10.0s" in render_markdown(r1),
        ),
    ]
    r2 = evaluate(bad, expected)
    checks += [
        ("bad report fails", not r2.passed),
        (
            "sqli and cors reported missing",
            [m.exp["id"] for m in r2.missing] == ["sqli-login", "cors"],
        ),
        ("false positive on safe endpoint", len(r2.false_positives) == 1),
        ("incomplete status is a problem", bool(r2.problems)),
        (
            "optional finding above max_severity is listed as unexpected",
            "auth.public" in [x["rule_id"] for x in r2.unexpected],
        ),
        ("markdown lists MISSING", "**MISSING**" in render_markdown(r2)),
    ]
    r3 = evaluate(
        bad, expected, allow_missing=["sqli-login", "cors"], allow_incomplete=True
    )
    checks += [
        ("waivers only leave the false positive", r3.missing == [] and not r3.passed)
    ]
    try:
        evaluate({"status": "completed"}, expected)
        checks.append(("report without findings rejected", False))
    except InputError:
        checks.append(("report without findings rejected", True))

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return 1 if failed else 0


# ----------------------------------------------------------------------------- CLI


def _load(path: Path, kind: str) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise InputError(f"cannot read {kind} {path}: {exc}") from exc
    try:
        return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise InputError(f"cannot parse {kind} {path}: {exc}") from exc


#: The demo lab's ground truth, found from the script so any working directory works.
DEFAULT_EXPECTATIONS: Final = (
    Path(__file__).resolve().parent.parent
    / "chaos_kitten"
    / "demo"
    / "expected_findings.yaml"
)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("report", nargs="?", type=Path, help="JSON report (ScanResult)")
    parser.add_argument(
        "expected",
        nargs="?",
        type=Path,
        default=DEFAULT_EXPECTATIONS,
        help="ground truth (default: the demo lab's, %(default)s)",
    )
    parser.add_argument(
        "--markdown", type=Path, help="also append the table to this file"
    )
    parser.add_argument(
        "--allow-missing",
        action="append",
        default=[],
        metavar="ID",
        help="waive an expected finding id (repeatable; use sparingly)",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="do not fail when the scan status is not 'completed'",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="run built-in checks and exit"
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()
    if args.report is None:
        parser.error("report is required (or use --self-test)")
    try:
        report = _load(args.report, "report")
        expected = _load(args.expected, "expectations")
        if not isinstance(report, Mapping) or not isinstance(expected, Mapping):
            raise InputError("report and expectations must both be mappings")
        result = evaluate(
            report,
            expected,
            allow_missing=args.allow_missing,
            allow_incomplete=args.allow_incomplete,
        )
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    table = render_markdown(result)
    print(table)
    if args.markdown:
        with args.markdown.open("a", encoding="utf-8") as fh:
            fh.write(table + "\n")
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
