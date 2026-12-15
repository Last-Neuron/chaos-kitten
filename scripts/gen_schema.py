#!/usr/bin/env python3
"""Generate the JSON Schema of ``chaos-kitten.yaml`` from the pydantic model.

Usage::

    python scripts/gen_schema.py           # (re)write schemas/chaos-kitten.schema.json
    python scripts/gen_schema.py --check   # CI: exit 1 if the file is out of date

Editors pick the schema up through the modeline at the top of
``examples/chaos-kitten.example.yaml``::

    # yaml-language-server: $schema=https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/schemas/chaos-kitten.schema.json
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schemas" / "chaos-kitten.schema.json"
SCHEMA_ID = (
    "https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/"
    "schemas/chaos-kitten.schema.json"
)


def build_schema() -> dict[str, Any]:
    # Work from a plain checkout too (CI installs the package, contributors may not).
    sys.path.insert(0, str(ROOT))
    from chaos_kitten.config.schema import ChaosKittenConfig

    schema = ChaosKittenConfig.model_json_schema(mode="validation")
    schema.pop("title", None)
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": SCHEMA_ID,
        "title": "Chaos Kitten configuration (chaos-kitten.yaml, version 1)",
        **schema,
    }


def render(schema: dict[str, Any]) -> str:
    return json.dumps(schema, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if the committed schema differs from the generated one",
    )
    args = parser.parse_args(argv)

    text = render(build_schema())
    if args.check:
        current = (
            SCHEMA_PATH.read_text(encoding="utf-8") if SCHEMA_PATH.exists() else ""
        )
        if current == text:
            print(f"{SCHEMA_PATH.relative_to(ROOT)} is up to date")
            return 0
        sys.stdout.writelines(
            difflib.unified_diff(
                current.splitlines(keepends=True),
                text.splitlines(keepends=True),
                "committed",
                "generated",
            )
        )
        print(
            f"\n{SCHEMA_PATH.relative_to(ROOT)} is out of date: "
            "run `python scripts/gen_schema.py` and commit the result",
            file=sys.stderr,
        )
        return 1

    SCHEMA_PATH.parent.mkdir(parents=True, exist_ok=True)
    SCHEMA_PATH.write_text(text, encoding="utf-8")
    print(f"wrote {SCHEMA_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
