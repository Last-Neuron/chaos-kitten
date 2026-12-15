#!/usr/bin/env python3
"""Score a Chaos Kitten JSON report against the demo lab's ground truth.

Usage::

    python scripts/check_benchmark.py chaos-kitten-reports/chaos-kitten-report.json \
        [chaos_kitten/demo/expected_findings.yaml] [--markdown "$GITHUB_STEP_SUMMARY"] \
        [--with fuzz --with stateful --with race --with destructive_mode]
    python scripts/check_benchmark.py --self-test

The report is ``ScanResult.model_dump(mode="json")`` (the ``json`` report format).
The matching rules are documented at the top of ``expected_findings.yaml``:

* every entry of ``expected_findings`` must be satisfied by at least one finding
  (rule, endpoint, MCP tool, parameter/location when given, severity >=
  min_severity, confidence >= min_confidence). Entries with ``requires`` are
  demanded only when every listed run setting was enabled for the scan
  (``--with SETTING``; the default demo scan enables none) and are listed as
  skipped otherwise;
* no finding may sit on a ``safe_endpoints`` entry, or be attributed to a
  ``safe_mcp_tools`` tool, unless its rule id matches
  ``safe_endpoint_policy.allowed_rule_patterns`` (host-wide passive issues);
* other findings are tolerated; those not covered by ``optional_findings``
  (rule, endpoint, MCP tool and, when given, ``max_severity``) are listed
  separately.

MCP findings carry the MCP endpoint as their path, optionally with a
``#tool.<name>`` suffix (``POST /mcp#tool.lookup_order``); the tool of a
finding is attributed in the order documented in ``expected_findings.yaml``,
using the tool names the report's coverage rows list for that endpoint.

Prints a Markdown benchmark table and exits 0 (pass), 1 (benchmark failed) or
2 (bad input). Deliberately independent of the ``chaos_kitten`` package so it
can score any report with the same JSON shape.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import yaml

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONFIDENCE_RANK = {"tentative": 0, "firm": 1, "certain": 2}
#: The ``requires`` vocabulary: scan phases and safety.destructive_mode.
RUN_SETTINGS: Final = ("fuzz", "stateful", "race", "destructive_mode")
#: Prefixes of MCP tool arguments inside the JSON-RPC ``tools/call`` envelope.
MCP_ARGUMENT_PREFIXES: Final = ("params.arguments.", "arguments.")

_TOOL_SUFFIX: Final = re.compile(r"#tool\.([A-Za-z0-9_][A-Za-z0-9_.\-/:@]{0,127})$")

Finding = Mapping[str, Any]
#: MCP endpoint path -> the tool names known for it.
Tools = Mapping[str, set[str]]


class InputError(Exception):
    """The report or the expectations file is unusable (exit code 2)."""


# ----------------------------------------------------------------------------- matching


def _norm_param(value: Any) -> str | None:
    """'/username' -> 'username', '/a/b' -> 'a.b'; None stays None.

    MCP tool arguments live in the JSON-RPC envelope:
    '/params/arguments/order_id' and 'params.arguments.order_id' -> 'order_id'.
    """
    if value is None:
        return None
    text = str(value).strip()
    if text.startswith("/"):
        parts = [p.replace("~1", "/").replace("~0", "~") for p in text[1:].split("/")]
        text = ".".join(parts)
    for prefix in MCP_ARGUMENT_PREFIXES:
        if text.startswith(prefix) and len(text) > len(prefix):
            return text[len(prefix) :]
    return text


def endpoint_path(path: Any) -> str | None:
    """A finding path without its operation suffix ('/mcp#tool.x' -> '/mcp')."""
    if path is None:
        return None
    return str(path).split("#", 1)[0]


def demanded(entry: Mapping[str, Any], settings: Iterable[str]) -> bool:
    """Whether a run with ``settings`` enabled must satisfy ``entry`` (``requires``)."""
    return {str(r) for r in entry.get("requires") or ()} <= set(settings)


# ----------------------------------------------------------------- MCP tools


def report_tools(report: Mapping[str, Any]) -> dict[str, set[str]]:
    """MCP endpoint path -> tool names, from the report's coverage keys.

    Coverage rows of MCP tools are keyed ``POST <endpoint>#tool.<name>``.
    """
    tools: dict[str, set[str]] = {}
    for row in report.get("coverage") or ():
        if not isinstance(row, Mapping):
            continue
        method, _, path = str(row.get("key", "")).partition(" ")
        found = _TOOL_SUFFIX.search(path)
        if method.upper() == "POST" and found:
            tools.setdefault(path[: found.start()], set()).add(found.group(1))
    return tools


def expected_tools(expected: Mapping[str, Any]) -> dict[str, set[str]]:
    """MCP endpoint path -> tool names named by the expectations file."""
    tools: dict[str, set[str]] = {}
    for key in ("expected_findings", "optional_findings"):
        for entry in expected.get(key) or ():
            if (
                isinstance(entry, Mapping)
                and entry.get("mcp_tool")
                and entry.get("path")
            ):
                tools.setdefault(str(entry["path"]), set()).add(str(entry["mcp_tool"]))
    for entry in expected.get("safe_mcp_tools") or ():
        if isinstance(entry, Mapping) and entry.get("endpoint") and entry.get("tool"):
            tools.setdefault(str(entry["endpoint"]), set()).add(str(entry["tool"]))
    return tools


def _json_body(spec: Mapping[str, Any]) -> Any:
    body = spec.get("body")
    if not isinstance(body, Mapping):
        return None
    if body.get("kind") == "json":
        return body.get("value")
    content = body.get("content")
    if isinstance(content, str) and "tools/call" in content:
        try:
            return json.loads(content)
        except ValueError:
            return None
    return None


def _evidence_exchanges(finding: Finding) -> list[Mapping[str, Any]]:
    evidence = finding.get("evidence")
    if not isinstance(evidence, Mapping):
        return []
    exchanges = [e for e in evidence.get("exchanges") or () if isinstance(e, Mapping)]
    baseline = evidence.get("baseline")
    if isinstance(baseline, Mapping):
        exchanges.append(baseline)
    return exchanges


def _tagged_tools(exchanges: Sequence[Mapping[str, Any]]) -> set[str]:
    out: set[str] = set()
    for exchange in exchanges:
        spec = exchange.get("spec")
        tags = spec.get("tags") if isinstance(spec, Mapping) else None
        if isinstance(tags, Mapping):
            found = _TOOL_SUFFIX.search(str(tags.get("endpoint", "")))
            if found:
                out.add(found.group(1))
    return out


def _called_tools(exchanges: Sequence[Mapping[str, Any]]) -> set[str]:
    out: set[str] = set()
    for exchange in exchanges:
        spec = exchange.get("spec")
        value = _json_body(spec) if isinstance(spec, Mapping) else None
        for message in value if isinstance(value, list) else [value]:
            if (
                not isinstance(message, Mapping)
                or message.get("method") != "tools/call"
            ):
                continue
            params = message.get("params")
            name = params.get("name") if isinstance(params, Mapping) else None
            if isinstance(name, str):
                out.add(name)
    return out


def finding_tool(finding: Finding, tools: Tools) -> str | None:
    """The MCP tool ``finding`` is about (``mcp_tool`` in expected_findings.yaml).

    In order: the ``#tool.<name>`` suffix of the finding's path; the
    ``#tool.<name>`` suffix of the endpoint the evidence requests were built
    for; the ``params.name`` of the evidence's ``tools/call`` requests; the
    finding's parameter when it is a tool name of that endpoint; the one tool
    of that endpoint named (as a whole word) in the title, evidence summary
    or matched lines. ``None`` when none of these singles out one tool.
    """
    found = _TOOL_SUFFIX.search(str(finding.get("path") or ""))
    if found:
        return found.group(1)
    exchanges = _evidence_exchanges(finding)
    for attributed in (_tagged_tools(exchanges), _called_tools(exchanges)):
        if len(attributed) == 1:
            return attributed.pop()
        if attributed:
            return None  # evidence about several tools: ambiguous
    names = tools.get(endpoint_path(finding.get("path")) or "", set())
    parameter = finding.get("parameter")
    if isinstance(parameter, str) and parameter in names:
        return parameter
    evidence = finding.get("evidence")
    evidence = evidence if isinstance(evidence, Mapping) else {}
    text = "\n".join(
        str(x)
        for x in (
            finding.get("title") or "",
            evidence.get("summary") or "",
            *(evidence.get("matched") or ()),
        )
    )
    mentioned = {
        name
        for name in names
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text)
    }
    return mentioned.pop() if len(mentioned) == 1 else None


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
    return path is None or endpoint_path(finding.get("path")) == path


def tool_matches(finding: Finding, entry: Mapping[str, Any], tools: Tools) -> bool:
    """``entry['mcp_tool']`` (when set) is the tool ``finding`` is attributed to."""
    tool = entry.get("mcp_tool")
    return tool is None or finding_tool(finding, tools) == str(tool)


def _severity(finding: Finding) -> int:
    return SEVERITY_RANK.get(str(finding.get("severity", "")).lower(), -1)


def optional_covers(
    finding: Finding, optional: Mapping[str, Any], tools: Tools | None = None
) -> bool:
    """Whether an ``optional_findings`` entry tolerates ``finding``.

    The rule, endpoint and MCP tool must match, and a finding above the
    entry's ``max_severity`` (e.g. ``info`` for a public endpoint) is not
    covered.
    """
    if not rule_matches(
        str(finding.get("rule_id", "")), None, optional.get("rule_patterns") or ()
    ):
        return False
    if not endpoint_matches(finding, optional.get("method"), optional.get("path")):
        return False
    if not tool_matches(finding, optional, tools or {}):
        return False
    cap = optional.get("max_severity")
    return cap is None or _severity(finding) <= SEVERITY_RANK[str(cap).lower()]


def finding_satisfies(
    finding: Finding, exp: Mapping[str, Any], tools: Tools | None = None
) -> bool:
    if not rule_matches(
        str(finding.get("rule_id", "")),
        exp.get("rule_category"),
        exp.get("rule_patterns") or (),
    ):
        return False
    if not endpoint_matches(finding, exp.get("method"), exp.get("path")):
        return False
    if not tool_matches(finding, exp, tools or {}):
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
    #: Not demanded: the run did not enable every setting in ``requires``.
    skipped: bool = False

    @property
    def ok(self) -> bool:
        return bool(self.matches) or self.waived or self.skipped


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
    settings: frozenset[str] = frozenset()
    notes: list[str] = field(default_factory=list)
    #: MCP endpoint path -> tool names (for attributing MCP findings).
    tools: dict[str, set[str]] = field(default_factory=dict)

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


def _tools_for(
    report: Mapping[str, Any], expected: Mapping[str, Any]
) -> dict[str, set[str]]:
    tools = report_tools(report)
    for path, names in expected_tools(expected).items():
        tools.setdefault(path, set()).update(names)
    return tools


def is_false_positive(
    finding: Finding,
    expected: Mapping[str, Any],
    tools: Tools,
) -> bool:
    """A finding on a safe endpoint or safe MCP tool outside the host-wide policy."""
    policy = expected.get("safe_endpoint_policy") or {}
    allowed = [str(p) for p in policy.get("allowed_rule_patterns") or ()]
    if rule_matches(str(finding.get("rule_id", "")), None, allowed):
        return False
    method = str(finding.get("method") or "").upper()
    path = endpoint_path(finding.get("path"))
    safe = {
        (str(s.get("method", "")).upper(), s.get("path"))
        for s in expected.get("safe_endpoints") or ()
    }
    if (method, path) in safe:
        return True
    safe_tools = {
        (t.get("endpoint"), t.get("tool"))
        for t in expected.get("safe_mcp_tools") or ()
        if isinstance(t, Mapping)
    }
    return (
        method == "POST"
        and any(endpoint == path for endpoint, _ in safe_tools)
        and (path, finding_tool(finding, tools)) in safe_tools
    )


def evaluate(
    report: Mapping[str, Any],
    expected: Mapping[str, Any],
    *,
    settings: Iterable[str] = (),
    allow_missing: Sequence[str] = (),
    allow_incomplete: bool = False,
) -> BenchmarkResult:
    """Score ``report`` against ``expected``.

    ``settings`` are the run settings the scan enabled (``RUN_SETTINGS``);
    expectations whose ``requires`` are not all enabled are skipped.
    """
    findings = _findings(report)
    exps = expected.get("expected_findings")
    if not isinstance(exps, list) or not exps:
        raise InputError("expectations file has no 'expected_findings' list")
    enabled = frozenset(str(s) for s in settings)
    unknown = sorted(enabled - set(RUN_SETTINGS))
    if unknown:
        raise InputError(
            f"unknown run setting(s) {', '.join(unknown)} "
            f"(known: {', '.join(RUN_SETTINGS)})"
        )
    tools = _tools_for(report, expected)

    results = [
        ExpectationResult(
            exp=e,
            matches=[f for f in findings if finding_satisfies(f, e, tools)],
            waived=str(e.get("id")) in allow_missing,
            skipped=not demanded(e, enabled),
        )
        for e in exps
    ]

    false_positives = [f for f in findings if is_false_positive(f, expected, tools)]

    optional = expected.get("optional_findings") or []
    matched_ids = {id(f) for r in results for f in r.matches}
    fp_ids = {id(f) for f in false_positives}
    unexpected = [
        f
        for f in findings
        if id(f) not in matched_ids
        and id(f) not in fp_ids
        and not any(optional_covers(f, o, tools) for o in optional)
    ]

    notes: list[str] = []
    lab = expected.get("lab")
    scanned = {
        endpoint_path(str(row.get("key", "")).partition(" ")[2])
        for row in report.get("coverage") or ()
        if isinstance(row, Mapping)
    }
    mcp_endpoints = lab.get("mcp_endpoints") if isinstance(lab, Mapping) else None
    for mcp_endpoint in mcp_endpoints or ():
        if str(mcp_endpoint) not in scanned:
            notes.append(
                f"MCP endpoint {mcp_endpoint} was not scanned (its expectations "
                f"need `--mcp {mcp_endpoint}` / target.mcp_endpoints)"
            )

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
        settings=enabled,
        notes=notes,
        tools=tools,
    )


# ----------------------------------------------------------------------------- output


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _describe(f: Finding, tools: Tools | None = None) -> str:
    where = f"{f.get('method') or '*'} {f.get('path') or '*'}"
    tool = finding_tool(f, tools) if tools is not None else None
    if tool and f"#tool.{tool}" not in where:
        where += f" (tool {tool})"
    param = f" `{f.get('parameter')}`" if f.get("parameter") else ""
    return (
        f"`{f.get('rule_id')}` {where}{param} "
        f"({f.get('severity')}/{f.get('confidence')})"
    )


def render_markdown(result: BenchmarkResult) -> str:
    demanded_results = [r for r in result.expectations if not r.skipped]
    found = sum(1 for r in demanded_results if r.matches)
    total = len(demanded_results)
    skipped = len(result.expectations) - total
    verdict = "PASS" if result.passed else "FAIL"
    settings = ", ".join(sorted(result.settings)) or "default scan"
    lines = [
        f"## Chaos Kitten benchmark: {verdict}",
        "",
        f"Detected **{found}/{total}** expected vulnerabilities"
        + (
            f" ({skipped} skipped: not enabled in this run: {settings})"
            if skipped
            else ""
        )
        + ", "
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
        if e.get("mcp_tool"):
            endpoint += f" tool `{e['mcp_tool']}`"
        if e.get("parameter"):
            endpoint += f" `{e['parameter']}`"
        if r.matches:
            mark = "found"
        elif r.skipped:
            mark = (
                "skipped (requires "
                + ", ".join(map(str, e.get("requires") or ()))
                + ")"
            )
        else:
            mark = "waived" if r.waived else "**MISSING**"
        lines.append(
            "| "
            + " | ".join(
                _cell(x)
                for x in (
                    f"{e.get('id')} (VULN-{int(e.get('vuln', 0)):02d})",
                    endpoint,
                    f"{e.get('min_severity')}/{e.get('min_confidence')}",
                    mark,
                    _describe(r.matches[0], result.tools) if r.matches else "",
                )
            )
            + " |"
        )
    if result.false_positives:
        lines += ["", "### False positives on safe endpoints", ""]
        lines += [
            f"- {_cell(_describe(f, result.tools))}" for f in result.false_positives
        ]
    if result.unexpected:
        lines += ["", "<details><summary>Other findings (tolerated)</summary>", ""]
        lines += [f"- {_cell(_describe(f, result.tools))}" for f in result.unexpected]
        lines += ["", "</details>"]
    if result.problems:
        lines += ["", "### Problems", ""]
        lines += [f"- {p}" for p in result.problems]
    if result.notes and result.missing:
        lines += ["", "### Notes", ""]
        lines += [f"- {_cell(n)}" for n in result.notes]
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
    checks += _self_test_mcp_and_requires()

    failed = [name for name, ok in checks if not ok]
    for name, ok in checks:
        print(f"{'ok  ' if ok else 'FAIL'} {name}")
    return 1 if failed else 0


def _self_test_mcp_and_requires() -> list[tuple[str, bool]]:
    """``requires`` gating, MCP tool attribution and safe MCP tools."""
    expected = {
        "lab": {"mcp_endpoints": ["/mcp", "/mcp-secure"]},
        "expected_findings": [
            {
                "id": "mcp-sqli",
                "vuln": 18,
                "rule_category": "sqli",
                "method": "POST",
                "path": "/mcp",
                "mcp_tool": "lookup_order",
                "location": "body",
                "parameter": "order_id",
                "min_severity": "high",
                "min_confidence": "firm",
            },
            {
                "id": "mcp-poisoning",
                "vuln": 16,
                "rule_patterns": ["mcp.tool-poisoning*"],
                "method": "POST",
                "path": "/mcp",
                "mcp_tool": "add_numbers",
                "min_severity": "high",
                "min_confidence": "firm",
            },
            {
                "id": "race",
                "vuln": 23,
                "rule_category": "race",
                "method": "POST",
                "path": "/api/redeem",
                "min_severity": "high",
                "min_confidence": "firm",
                "requires": ["destructive_mode", "race"],
            },
        ],
        "optional_findings": [
            {
                "id": "dangerous-read-file",
                "rule_patterns": ["mcp.dangerous*"],
                "method": "POST",
                "path": "/mcp",
                "mcp_tool": "read_file",
            }
        ],
        "safe_endpoints": [{"method": "POST", "path": "/mcp-secure"}],
        "safe_mcp_tools": [{"endpoint": "/mcp", "tool": "get_weather"}],
        "safe_endpoint_policy": {"allowed_rule_patterns": ["header*"]},
    }
    coverage = [
        {"key": f"POST /mcp#tool.{name}"}
        for name in ("lookup_order", "add_numbers", "read_file", "get_weather")
    ] + [{"key": "POST /mcp"}, {"key": "POST /mcp-secure"}]

    def f(rule: str, path: str, **kw: Any) -> dict[str, Any]:
        return {
            "rule_id": rule,
            "title": kw.get("title", "finding"),
            "method": "POST",
            "path": path,
            "severity": kw.get("severity", "high"),
            "confidence": "firm",
            "parameter": kw.get("parameter"),
            "location": kw.get("location"),
            "evidence": {"summary": kw.get("summary", "x"), "matched": [],
                         "exchanges": kw.get("exchanges", [])},
        }  # fmt: skip

    def call(tool: str) -> dict[str, Any]:
        return {"spec": {"body": {"kind": "json", "value": {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": tool, "arguments": {}}}}, "tags": {}}}  # fmt: skip

    def tagged(tool: str) -> dict[str, Any]:
        return {"spec": {"tags": {"endpoint": f"POST /mcp#tool.{tool}"}}}

    sqli = {"parameter": "/params/arguments/order_id", "location": "body"}
    good = {
        "status": "completed",
        "coverage": coverage,
        "findings": [
            # attributed by the evidence request's tools/call body
            f("sqli.error", "/mcp", exchanges=[call("lookup_order")], **sqli),
            # attributed by the path suffix
            f("mcp.tool-poisoning", "/mcp#tool.add_numbers"),
            f("mcp.dangerous-capability", "/mcp#tool.read_file", severity="low"),
            f("headers.missing", "/mcp-secure", severity="low"),  # allowed on safe
        ],
    }
    r1 = evaluate(good, expected)
    checks = [
        ("MCP report passes", r1.passed),
        ("race expectation skipped by default", r1.expectations[2].skipped),
        (
            "optional MCP finding of the right tool tolerated",
            [x["rule_id"] for x in r1.unexpected] == ["headers.missing"],
        ),
        ("skipped expectations shown", "skipped (requires" in render_markdown(r1)),
    ]
    r2 = evaluate(good, expected, settings=["race", "destructive_mode"])
    checks.append(
        (
            "requires demanded when enabled",
            [m.exp["id"] for m in r2.missing] == ["race"],
        )
    )
    checks.append(
        (
            "requires needs every setting",
            evaluate(good, expected, settings=["race"]).passed,
        )
    )
    wrong = {
        "status": "completed",
        "coverage": coverage,
        "findings": [
            # wrong tool (tag), ambiguous text, unknown tool parameter
            f("sqli.error", "/mcp", exchanges=[tagged("read_file")], **sqli),
            f("mcp.tool-poisoning", "/mcp", summary="add_numbers or read_file"),
            # safe tool (parameter names it) and safe endpoint
            f("ssti.marker", "/mcp", parameter="get_weather"),
            f("sqli.error", "/mcp-secure#tool.echo", **sqli),
            f(
                "mcp.dangerous-capability",
                "/mcp",
                parameter="read_file",
                severity="low",
            ),
        ],
    }
    r3 = evaluate(wrong, expected)
    checks += [
        (
            "MCP tool attribution rejects other or ambiguous tools",
            [m.exp["id"] for m in r3.missing] == ["mcp-sqli", "mcp-poisoning"],
        ),
        (
            "safe MCP tool and safe MCP endpoint are false positives",
            len(r3.false_positives) == 2,
        ),  # fmt: skip
        (
            "tool-level parameter attributes the tool",
            not any(x["rule_id"] == "mcp.dangerous-capability" for x in r3.unexpected),
        ),  # fmt: skip
        (
            "params.arguments.<arg> normalised to <arg>",
            _norm_param("params.arguments.order_id") == "order_id"
            and _norm_param("/params/arguments/a/b") == "a.b",
        ),
        (
            "unscanned MCP endpoint noted",
            bool(evaluate({"status": "completed", "findings": []}, expected).notes),
        ),
    ]
    try:
        evaluate(good, expected, settings=["turbo"])
        checks.append(("unknown run setting rejected", False))
    except InputError:
        checks.append(("unknown run setting rejected", True))
    return checks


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
        "--with",
        dest="settings",
        action="append",
        default=[],
        choices=RUN_SETTINGS,
        metavar="SETTING",
        help="a run setting the scan enabled, demanding the expectations that "
        "`require` it (repeatable): " + ", ".join(RUN_SETTINGS),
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
            settings=args.settings,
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
