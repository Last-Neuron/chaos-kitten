"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers.

* ``tool.driver.rules`` — one rule per ``rule_id`` with descriptions, Markdown
  help, ``security-severity`` (GitHub's numeric severity), ``precision`` and
  CWE/OWASP tags.
* ``results`` — one per finding with ``partialFingerprints`` (the stable
  finding id, so GitHub tracks alerts across runs), a physical location (the
  line of an audited file, or the spec file when that is a local file), and a logical location naming the
  endpoint. With exchanges included, ``webRequest``/``webResponse`` carry
  (capped, credential-masked) evidence.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import quote, urlsplit

from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Finding, location_label, mcp_location
from chaos_kitten.models.http import Exchange
from chaos_kitten.models.scan import ScanResult, ScanStatus, UntestedCheck
from chaos_kitten.reporting._redact import mask_body, mask_header_value
from chaos_kitten.reporting._text import (
    excerpt,
    json_text,
    neutralize,
    safe_url,
    shorten,
)
from chaos_kitten.reporting.markdown import PROJECT_URL, md_inline
from chaos_kitten.reporting.summary import risk_score
from chaos_kitten.reporting.taxonomy import category_label, cwe_number, owasp_ref

__all__ = [
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "build_sarif",
    "render_sarif",
    "security_severity",
    "sarif_level",
]

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
FINGERPRINT_KEY = "chaosKittenFindingId/v1"
_BODY_LIMIT = 4_096

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub buckets: >= 9.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low.
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}
_PROBLEM_SEVERITY = {"error": "error", "warning": "warning", "note": "recommendation"}
_PRECISION = {
    Confidence.CERTAIN: "very-high",
    Confidence.FIRM: "high",
    Confidence.TENTATIVE: "medium",
}
_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_WINDOWS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")


def sarif_level(severity: Severity) -> str:
    """SARIF ``level`` for a severity (error / warning / note)."""
    return _LEVEL[severity]


def security_severity(severity: Severity) -> str:
    """GitHub ``security-severity`` (a numeric string) for a severity."""
    return _SECURITY_SEVERITY[severity]


def _rule_name(rule_id: str) -> str:
    words = re.split(r"[^A-Za-z0-9]+", rule_id)
    name = "".join(w[:1].upper() + w[1:] for w in words if w)
    return name or "Finding"


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _cwe_tag(cwe: str) -> str | None:
    number = cwe_number(cwe)
    return f"external/cwe/cwe-{number:03d}" if number is not None else None


def _help_markdown(finding: Finding) -> str:
    parts = []
    if finding.description:
        parts.append(md_inline(finding.description, 2_000))
    if finding.remediation:
        parts.append("**Remediation**\n\n" + md_inline(finding.remediation, 2_000))
    refs = [u for u in (safe_url(r) for r in finding.references) if u]
    if refs:
        parts.append("**References**\n\n" + "\n".join(f"- <{u}>" for u in refs[:10]))
    return "\n\n".join(parts) or md_inline(finding.title)


def _rule(rule_id: str, findings: Sequence[Finding]) -> dict[str, Any]:
    worst = max(findings, key=lambda f: (f.severity.rank, f.confidence.rank))
    best_conf = max((f.confidence for f in findings), key=lambda c: c.rank)
    tags = ["security"]
    if worst.category:
        tags.append(shorten(category_label(worst.category), 60))
    cwes = sorted({c for f in findings for c in f.cwe})
    owasps = sorted({o for f in findings for o in f.owasp})
    tags += [t for t in (_cwe_tag(c) for c in cwes) if t]
    tags += [owasp_ref(o).label for o in owasps]
    level = _LEVEL[worst.severity]
    rule: dict[str, Any] = {
        "id": rule_id,
        "name": _rule_name(rule_id),
        "shortDescription": {"text": shorten(worst.title, 200) or rule_id},
        "fullDescription": {
            "text": shorten(worst.description or worst.title, 1_000) or rule_id
        },
        "help": {
            "text": shorten(
                worst.remediation or worst.description or worst.title, 2_000
            )
            or rule_id,
            "markdown": _help_markdown(worst),
        },
        "defaultConfiguration": {"level": level},
        "properties": {
            "tags": list(dict.fromkeys(tags)),
            "security-severity": _SECURITY_SEVERITY[worst.severity],
            "precision": _PRECISION[best_conf],
            "problem.severity": _PROBLEM_SEVERITY[level],
        },
    }
    help_uri = next((u for u in (safe_url(r) for r in worst.references) if u), None)
    if help_uri:
        rule["helpUri"] = help_uri
    if cwes:
        rule["properties"]["cwe"] = cwes
    if owasps:
        rule["properties"]["owasp"] = owasps
    return rule


def _artifact_location(spec_source: str | None) -> dict[str, str] | None:
    """Artifact location of a *local* spec file, else ``None``."""
    if not spec_source or not spec_source.strip():
        return None
    src = spec_source.strip()
    if _URI_SCHEME_RE.match(src):
        return {"uri": src} if src.lower().startswith("file://") else None
    if _WINDOWS_PATH_RE.match(src):
        return {"uri": PureWindowsPath(src).as_uri()}
    path = PurePosixPath(src.replace("\\", "/"))
    if path.is_absolute():
        return {"uri": path.as_uri()}
    rel = str(path)
    return {"uri": quote(rel, safe="/._-~"), "uriBaseId": "%SRCROOT%"}


def _operation_lines(spec_text: str | None) -> list[str]:
    return spec_text.splitlines() if spec_text else []


def _locate(lines: Sequence[str], method: str | None, path: str | None) -> int:
    """1-based line of the operation (or its path key) in the spec; 1 if unknown."""
    if not lines or not path:
        return 1
    key = re.compile(r"^\s*[\"']?" + re.escape(path) + r"[\"']?\s*:")
    for i, line in enumerate(lines):
        if not key.match(line):
            continue
        if not method:
            return i + 1
        indent = len(line) - len(line.lstrip())
        op = re.compile(r"^\s*[\"']?" + re.escape(method.lower()) + r"[\"']?\s*:")
        for j in range(i + 1, min(len(lines), i + 400)):
            nxt = lines[j]
            stripped = nxt.lstrip()
            if stripped and not nxt.lstrip().startswith(("#", "}", "]")):
                if len(nxt) - len(stripped) <= indent and stripped[:1] in (
                    "/",
                    '"',
                    "'",
                ):
                    break  # next path key at the same level
            if op.match(nxt):
                return j + 1
        return i + 1
    return 1


def _headers_dict(
    headers: Sequence[tuple[str, str]], keep: Sequence[str]
) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        clean = neutralize(mask_header_value(name, value, keep))
        key = neutralize(name)
        out[key] = f"{out[key]}, {clean}" if key in out else clean
    return out


def _ctype(headers: Sequence[tuple[str, str]]) -> str:
    return next((v for n, v in headers if n.lower() == "content-type"), "")


def _web_objects(exchange: Exchange, keep: Sequence[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    record = exchange.request
    if record is not None:
        request: dict[str, Any] = {
            "protocol": "HTTP",
            "version": "1.1",
            "target": neutralize(record.url),
            "method": neutralize(record.method.upper()),
            "headers": _headers_dict(record.headers, keep),
        }
        if record.body:
            request["body"] = {
                "text": neutralize(
                    excerpt(
                        mask_body(record.body, _ctype(record.headers), keep),
                        _BODY_LIMIT,
                    ).text
                )
            }
        out["webRequest"] = request
    response = exchange.response
    if response is not None:
        version = response.http_version.partition("/")[2] or "1.1"
        resp: dict[str, Any] = {
            "protocol": "HTTP",
            "version": version,
            "statusCode": response.status,
            "reasonPhrase": neutralize(response.reason),
            "headers": _headers_dict(response.headers, keep),
        }
        if response.body:
            resp["body"] = {
                "text": neutralize(
                    excerpt(
                        mask_body(response.body, _ctype(response.headers), keep),
                        _BODY_LIMIT,
                    ).text
                )
            }
        out["webResponse"] = resp
    elif record is not None:
        out["webResponse"] = {"noResponseReceived": True}
    return out


def _message(finding: Finding) -> str:
    _, tool, parameter = mcp_location(finding.path, finding.parameter)
    where = location_label(finding.method, finding.path) or "scan-wide"
    if parameter:
        loc = f"{finding.location.value} " if finding.location else ""
        kind = "argument" if tool else "parameter"
        where += f" ({loc}{kind} '{parameter}')"
    text = f"{finding.title} at {where}."
    if finding.evidence.summary:
        text += f" {finding.evidence.summary}"
    return shorten(text, 2_000) or finding.rule_id


def _result(
    finding: Finding,
    rule_index: int,
    artifact: dict[str, str] | None,
    spec_lines: Sequence[str],
) -> dict[str, Any]:
    endpoint = finding.endpoint or finding.path or "scan-wide"
    location: dict[str, Any] = {
        "logicalLocations": [
            {
                "name": shorten(endpoint, 300),
                "fullyQualifiedName": shorten(endpoint, 300),
                "kind": "resource",
            }
        ]
    }
    source = None
    if finding.source is not None:
        file = finding.source.file  # an address when the file was fetched to check it
        source = (
            {"uri": file} if file.startswith("https://") else _artifact_location(file)
        )
    if finding.source is not None and source is not None:
        location["physicalLocation"] = {
            "artifactLocation": source,
            "region": {"startLine": finding.source.line},
        }
    elif artifact is not None:
        location["physicalLocation"] = {
            "artifactLocation": dict(artifact),
            "region": {"startLine": _locate(spec_lines, finding.method, finding.path)},
        }
    properties: dict[str, Any] = {
        "confidence": finding.confidence.value,
        "severity": finding.severity.value,
        "category": finding.category,
        "endpoint": endpoint,
        "findingId": finding.id,
    }
    if finding.parameter:
        properties["parameter"] = finding.parameter
    if finding.location is not None:
        properties["parameterLocation"] = finding.location.value
    if finding.payload:
        properties["payload"] = shorten(finding.payload, 500)
    if finding.profile_id:
        properties["profileId"] = finding.profile_id
    if finding.evidence.matched:
        properties["matched"] = [shorten(m, 200) for m in finding.evidence.matched[:20]]
    if finding.poc:
        properties["poc"] = finding.poc
    if finding.tags:
        properties["tags"] = list(finding.tags)
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL[finding.severity],
        "message": {"text": _message(finding)},
        "locations": [location],
        "partialFingerprints": {FINGERPRINT_KEY: finding.id},
        "properties": properties,
    }
    if finding.accepted is not None:
        result["suppressions"] = [
            {
                "kind": "external",
                "status": "accepted",
                "justification": shorten(finding.accepted.reason, 1_000),
            }
        ]
    if finding.evidence.exchanges:
        keep = [finding.payload] if finding.payload else []
        result.update(_web_objects(finding.evidence.exchanges[0], keep))
    return result


def _untested_notification(
    key: str,
    item: UntestedCheck,
    artifact: dict[str, Any] | None,
    spec_lines: Sequence[str],
) -> dict[str, Any]:
    """A check without an answer: a notification, since it is not a result."""
    said = "was not tested" if item.outcome == "not_tested" else "got no clear answer"
    return {
        "level": "warning" if item.blocking else "note",
        "descriptor": {"id": f"{item.check}.{item.outcome.replace('_', '-')}"},
        "message": {
            "text": shorten(
                f"{key} {said} for {item.check.upper()}, so no result there is not a "
                f"pass: {item.reason}",
                2_000,
            )
        },
        "properties": {"endpoint": key, "blocking": item.blocking},
    }


def _automation_id(result: ScanResult) -> str:
    try:
        host = urlsplit(result.target).hostname or "target"
    except ValueError:
        host = "target"
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:100]
    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", result.id)[:100] or "scan"
    return f"chaos-kitten/{safe_host}/{safe_id}"


def build_sarif(result: ScanResult, *, spec_text: str | None = None) -> dict[str, Any]:
    """Build the SARIF log (as a dict) for an already prepared ``result``.

    ``spec_text`` (the spec file's content) is optional; when given, results
    point at the line of the affected operation instead of line 1.
    """
    grouped: dict[str, list[Finding]] = {}
    for finding in result.findings:
        grouped.setdefault(finding.rule_id, []).append(finding)
    rule_ids = list(grouped)
    rules = [_rule(rid, grouped[rid]) for rid in rule_ids]
    index = {rid: i for i, rid in enumerate(rule_ids)}
    artifact = _artifact_location(result.spec_source)
    spec_lines = _operation_lines(spec_text) if artifact else []

    driver: dict[str, Any] = {
        "name": "Chaos Kitten",
        "fullName": "Chaos Kitten API security scanner",
        "informationUri": PROJECT_URL,
        "version": result.tool_version or "unknown",
        "rules": rules,
    }
    if _SEMVER_RE.match(result.tool_version or ""):
        driver["semanticVersion"] = result.tool_version

    notifications = [
        {"level": "error", "message": {"text": shorten(e, 2_000) or "error"}}
        for e in result.errors
    ] + [
        {"level": "warning", "message": {"text": shorten(w, 2_000) or "warning"}}
        for w in result.warnings
    ]
    notifications += [
        _untested_notification(key, item, artifact, spec_lines)
        for key, item in result.untested()
    ]
    invocation: dict[str, Any] = {
        "executionSuccessful": result.status == ScanStatus.COMPLETED,
        "startTimeUtc": _iso(result.started_at),
    }
    end = _iso(result.finished_at)
    if end:
        invocation["endTimeUtc"] = end
    if notifications:
        invocation["toolExecutionNotifications"] = notifications

    risk = risk_score(result.findings)
    run: dict[str, Any] = {
        "tool": {"driver": driver},
        "automationDetails": {"id": _automation_id(result)},
        "invocations": [invocation],
        "results": [
            _result(f, index[f.rule_id], artifact, spec_lines) for f in result.findings
        ],
        "properties": {
            "scanId": result.id,
            "target": result.target,
            "status": result.status.value,
            "riskScore": risk.score,
            "profiles": list(result.profiles),
            "endpoints": result.stats.endpoints or len(result.coverage),
            "requestsSent": result.stats.requests_sent,
        },
    }
    if result.api_title:
        run["properties"]["apiTitle"] = result.api_title
    if result.spec_source:
        run["properties"]["specSource"] = result.spec_source
    if artifact is not None:
        run["artifacts"] = [{"location": dict(artifact), "roles": ["analysisTarget"]}]
    return {"$schema": SARIF_SCHEMA_URI, "version": SARIF_VERSION, "runs": [run]}


def render_sarif(result: ScanResult, *, spec_text: str | None = None) -> str:
    """Serialize :func:`build_sarif` as pretty JSON."""
    return json_text(build_sarif(result, spec_text=spec_text), indent=2) + "\n"
