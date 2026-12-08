"""Local fixtures for the profiles test area.

Kept independent of the (legacy) repository-root conftest: these fixtures only
build throwaway profile directories under ``tmp_path`` and never touch the
network, the demo server, or the real package data.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.profiles import builtin_profile_dir, load_profiles

VALID_PROFILE_YAML = """\
schema_version: 2
id: custom-sqli
name: Custom SQL Injection
category: injection
check: sqli
severity: high
description: A user-supplied profile for tests.
cwe: [CWE-89]
owasp: ["API8:2023 Security Misconfiguration"]
payloads:
  - "'"
remediation: >-
  Use parameterised queries everywhere and never concatenate user input into
  SQL statements; validate and type-cast all inputs at the boundary.
references:
  - "https://portswigger.net/web-security/sql-injection"
tags: [custom]
"""

# Overrides the built-in ``sqli`` profile by id, with a distinctive severity.
OVERRIDE_SQLI_YAML = """\
schema_version: 2
id: sqli
name: Overridden SQLi
category: injection
check: sqli
severity: low
description: Overrides the built-in sqli profile for tests.
cwe: [CWE-89]
owasp: ["A03:2021 Injection"]
payloads:
  - "'"
remediation: >-
  Use parameterised queries everywhere and never concatenate user input into
  SQL statements; validate and type-cast all inputs at the boundary.
references:
  - "https://portswigger.net/web-security/sql-injection"
"""

INVALID_PROFILE_YAML = """\
schema_version: 2
id: broken
name: Broken Profile
category: injection
check: sqli
severity: not-a-real-severity
description: Invalid because the severity is bogus.
remediation: x
references: ["https://example.com"]
"""

BAD_REGEX_PROFILE_YAML = r"""
schema_version: 2
id: bad-regex
name: Bad Regex Profile
category: other
check: generic
severity: info
description: A generic profile whose matcher regex does not compile.
remediation: Fix the regex.
references: ["https://example.com"]
matchers:
  - type: regex
    values: ["(unterminated"]
"""


@pytest.fixture(scope="session")
def builtin_dir() -> Path:
    """Filesystem path to the bundled builtin/ directory (source checkout)."""
    return Path(str(builtin_profile_dir()))


@pytest.fixture(scope="session")
def builtin_ids(builtin_dir: Path) -> list[str]:
    """Every built-in profile id (file stem)."""
    return sorted(p.stem for p in builtin_dir.glob("*.yaml"))


@pytest.fixture(scope="session")
def all_builtin(builtin_ids: list[str]) -> list[AttackProfile]:
    """Every built-in profile, including those disabled by default."""
    return load_profiles(include=builtin_ids)


@pytest.fixture()
def valid_extra_dir(tmp_path: Path) -> Path:
    d = tmp_path / "extra"
    d.mkdir()
    (d / "custom.yaml").write_text(VALID_PROFILE_YAML, encoding="utf-8")
    return d


@pytest.fixture()
def override_dir(tmp_path: Path) -> Path:
    d = tmp_path / "override"
    d.mkdir()
    (d / "sqli-override.yaml").write_text(OVERRIDE_SQLI_YAML, encoding="utf-8")
    return d


@pytest.fixture()
def invalid_file(tmp_path: Path) -> Path:
    p = tmp_path / "broken.yaml"
    p.write_text(INVALID_PROFILE_YAML, encoding="utf-8")
    return p


@pytest.fixture()
def bad_regex_file(tmp_path: Path) -> Path:
    p = tmp_path / "bad-regex.yaml"
    p.write_text(BAD_REGEX_PROFILE_YAML, encoding="utf-8")
    return p
