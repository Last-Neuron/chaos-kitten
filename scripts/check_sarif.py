#!/usr/bin/env python3
"""Validate a SARIF report against the official 2.1.0 schema plus GitHub needs.

Usage::

    python scripts/check_sarif.py chaos-kitten-reports/chaos-kitten-report.sarif

Checks (exit 1 on any failure, 2 on unreadable input):

* JSON Schema validity (vendored schema: tests/reporting/fixtures/sarif-schema-2.1.0.json);
* every result has a ``physicalLocation`` (GitHub code scanning drops results
  without one) and a ``partialFingerprints`` entry (stable alert identity);
* every ``ruleId`` used by a result is declared in ``tool.driver.rules``.

Needs ``jsonschema`` (installed with the ``dev`` extra).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMA = ROOT / "tests" / "reporting" / "fixtures" / "sarif-schema-2.1.0.json"


def problems(sarif: dict[str, Any], schema: dict[str, Any]) -> list[str]:
    import jsonschema

    out: list[str] = []
    validator_cls = jsonschema.validators.validator_for(schema)
    validator = validator_cls(schema, format_checker=jsonschema.FormatChecker())
    for err in sorted(validator.iter_errors(sarif), key=lambda e: list(e.path)):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        out.append(f"schema: {where}: {err.message}")

    for r_i, run in enumerate(sarif.get("runs") or []):
        rules = {
            rule.get("id")
            for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        }
        for i, result in enumerate(run.get("results") or []):
            label = f"runs[{r_i}].results[{i}] ({result.get('ruleId')})"
            locations = result.get("locations") or []
            if not any(loc.get("physicalLocation") for loc in locations):
                out.append(f"{label}: no physicalLocation (GitHub would drop it)")
            if not result.get("partialFingerprints"):
                out.append(f"{label}: no partialFingerprints")
            if result.get("ruleId") not in rules:
                out.append(f"{label}: ruleId not declared in tool.driver.rules")
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("sarif", type=Path)
    parser.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    args = parser.parse_args(argv)
    try:
        sarif = json.loads(args.sarif.read_text(encoding="utf-8"))
        schema = json.loads(args.schema.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    found = problems(sarif, schema)
    results = sum(len(run.get("results") or []) for run in sarif.get("runs") or [])
    for line in found[:200]:
        print(line)
    if found:
        print(f"{args.sarif}: {len(found)} problem(s) in {results} result(s)")
        return 1
    print(f"{args.sarif}: valid SARIF 2.1.0, {results} result(s), all GitHub-ready")
    return 0


if __name__ == "__main__":
    sys.exit(main())
