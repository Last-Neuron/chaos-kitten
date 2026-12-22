#!/usr/bin/env python3
"""Pre-release checks: the git tag, the package versions and CHANGELOG.md agree.

Usage::

    python scripts/release_check.py v1.0.0 [--notes release-notes.md]

* the tag must be ``v`` + ``chaos_kitten/_version.py``'s ``__version__``
  (PEP 440, e.g. ``v1.0.0`` or ``v1.1.0rc1``);
* ``npm/package.json`` must carry the same version in npm's spelling
  (``1.1.0rc1`` is ``1.1.0-rc.1`` there), because the npx launcher runs the PyPI
  release with its own version number;
* CHANGELOG.md must have a ``## [<version>] - YYYY-MM-DD`` section -- for a
  pre-release (``a``/``b``/``rc``) the section of the final version is accepted
  and may still say ``Unreleased``;
* ``--notes`` writes the GitHub release notes: ``.github/release-notes/<version>.md``
  when that file exists (a short summary for a big release), else that section's body.

Prints ``version=...`` and ``prerelease=true|false`` lines (append them to
``$GITHUB_OUTPUT``); exits 1 with an explanation when a check fails.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "chaos_kitten" / "_version.py"
CHANGELOG = ROOT / "CHANGELOG.md"
NPM_PACKAGE = ROOT / "npm" / "package.json"
RELEASE_NOTES = ROOT / ".github" / "release-notes"

_VERSION_RE = re.compile(r'^__version__\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)
_PEP440_RE = re.compile(
    r"^(?P<release>\d+\.\d+\.\d+)(?P<pre>(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?$"
)
_HEADING_RE = re.compile(r"^## \[(?P<version>[^\]]+)\](?:\s*-\s*(?P<date>.+))?\s*$")


def package_version() -> str:
    match = _VERSION_RE.search(VERSION_FILE.read_text(encoding="utf-8"))
    if not match:
        raise SystemExit(f"error: no __version__ in {VERSION_FILE}")
    return match.group(1)


def npm_version(version: str) -> str:
    """The SemVer spelling npm needs: ``1.1.0rc1`` -> ``1.1.0-rc.1``."""
    return re.sub(r"(a|b|rc)(\d+)$", r"-\1.\2", version)


def changelog_sections(text: str) -> dict[str, tuple[str, str]]:
    """``{version: (date_or_status, body)}`` for every ``## [x]`` heading."""
    sections: dict[str, tuple[str, str]] = {}
    current: str | None = None
    date = ""
    body: list[str] = []
    for line in text.splitlines():
        heading = _HEADING_RE.match(line)
        if heading or (line.startswith("[") and "]: " in line and current):
            # A new section, or the link reference definitions at the end.
            if current is not None:
                sections[current] = (date, "\n".join(body).strip() + "\n")
            current = None
            if heading:
                current = heading.group("version").strip()
                date = (heading.group("date") or "").strip()
                body = []
            continue
        if current is not None:
            body.append(line)
    if current is not None:
        sections[current] = (date, "\n".join(body).strip() + "\n")
    return sections


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("tag", help="git tag, e.g. v1.0.0")
    parser.add_argument("--notes", type=Path, help="write the release notes here")
    args = parser.parse_args(argv)

    errors: list[str] = []
    version = package_version()
    if args.tag != f"v{version}":
        errors.append(
            f"tag {args.tag!r} does not match chaos_kitten/_version.py "
            f"(__version__ = {version!r}, expected tag 'v{version}')"
        )
    parsed = _PEP440_RE.match(version)
    if not parsed:
        errors.append(f"version {version!r} is not X.Y.Z[aN|bN|rcN][.postN][.devN]")
    npm = json.loads(NPM_PACKAGE.read_text(encoding="utf-8"))["version"]
    if npm != npm_version(version):
        errors.append(
            f"npm/package.json has version {npm!r}, expected {npm_version(version)!r}"
        )
    prerelease = bool(parsed and (parsed.group("pre") or ".dev" in version))

    sections = changelog_sections(CHANGELOG.read_text(encoding="utf-8"))
    candidates = [version] + (
        [parsed.group("release")] if parsed and prerelease else []
    )
    found = next((v for v in candidates if v in sections), None)
    notes = ""
    if found is None:
        errors.append(f"CHANGELOG.md has no '## [{version}] - YYYY-MM-DD' section")
    else:
        date, notes = sections[found]
        dated = re.fullmatch(r"\d{4}-\d{2}-\d{2}", date) is not None
        if not prerelease and not dated:
            errors.append(
                f"CHANGELOG.md section [{found}] must carry the release date "
                f"('## [{found}] - YYYY-MM-DD'), found {date or 'no date'!r}"
            )
        if not notes.strip():
            errors.append(f"CHANGELOG.md section [{found}] is empty")

    if errors:
        for err in errors:
            print(f"::error title=Release check::{err}", file=sys.stderr)
        return 1

    summary = RELEASE_NOTES / f"{version}.md"
    if summary.is_file():
        notes = summary.read_text(encoding="utf-8")
    if args.notes:
        args.notes.write_text(notes, encoding="utf-8")
    print(f"version={version}")
    print(f"prerelease={'true' if prerelease else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
