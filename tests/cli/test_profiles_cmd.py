"""``chaos-kitten profiles``: list, show, validate (exit 2 on issues) and new."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

from typer.testing import Result

from chaos_kitten.profiles import builtin_profile_dir, load_profile_file

Cli = Callable[..., Result]

VALID = """\
schema_version: 2
id: ldap-injection
name: LDAP Injection
category: injection
check: generic
severity: high
description: Injects LDAP metacharacters.
targets: {locations: [query]}
payloads: ["*)(uid=*"]
matchers:
  - {type: regex, values: ["LDAPException"]}
remediation: Escape input.
tags: [ldap]
"""


def test_list_table_and_json(cli: Cli) -> None:
    result = cli("profiles", "list")
    assert result.exit_code == 0
    assert "sqli" in result.stdout and "attack profile(s)" in result.stdout
    data = json.loads(cli("profiles", "list", "--json").stdout)
    ids = {item["id"] for item in data}
    assert {"sqli", "xss", "bola"} <= ids
    assert {"id", "category", "check", "severity", "default_enabled"} <= set(data[0])


def test_list_includes_disabled_and_extra_dirs(cli: Cli, tmp_path: Path) -> None:
    extra = tmp_path / "profiles"
    extra.mkdir()
    (extra / "ldap.yaml").write_text(
        VALID.replace(
            "schema_version: 2\n", "schema_version: 2\ndefault_enabled: false\n"
        ),
        encoding="utf-8",
    )
    data = json.loads(cli("profiles", "list", "--json", "--dir", str(extra)).stdout)
    ldap = next(item for item in data if item["id"] == "ldap-injection")
    assert ldap["default_enabled"] is False


def test_list_category_filter(cli: Cli) -> None:
    data = json.loads(
        cli("profiles", "list", "--json", "--category", "injection").stdout
    )
    assert data and all(item["category"] == "injection" for item in data)
    assert cli("profiles", "list", "--category", "nope").exit_code == 2


def test_show(cli: Cli) -> None:
    result = cli("profiles", "show", "sqli")
    assert result.exit_code == 0
    assert "SQL Injection" in result.stdout and "Remediation" in result.stdout
    data = json.loads(cli("profiles", "show", "sqli", "--json").stdout)
    assert data["id"] == "sqli" and data["payloads"]


def test_show_unknown_suggests(cli: Cli) -> None:
    result = cli("profiles", "show", "sql")
    assert result.exit_code == 2
    assert "sqli" in result.stderr


def test_validate_builtin_directory(cli: Cli) -> None:
    builtin = Path(str(builtin_profile_dir()))
    result = cli("profiles", "validate", str(builtin))
    assert result.exit_code == 0, result.stdout
    assert "All good" in result.stdout


def test_validate_reports_issues_with_exit_2(cli: Cli, tmp_path: Path) -> None:
    good = tmp_path / "good"
    good.mkdir()
    (good / "ldap.yaml").write_text(VALID, encoding="utf-8")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "broken.yaml").write_text(
        VALID.replace("severity: high", "severity: extreme"), encoding="utf-8"
    )
    (bad / "notyaml.yml").write_text("key: [unclosed", encoding="utf-8")
    single = tmp_path / "unknown-check.yaml"
    single.write_text(
        VALID.replace("check: generic", "check: telepathy"), encoding="utf-8"
    )

    assert cli("profiles", "validate", str(good)).exit_code == 0
    result = cli(
        "profiles",
        "validate",
        str(good),
        str(bad),
        str(single),
        str(tmp_path / "missing"),
    )
    assert result.exit_code == 2
    out = result.stdout
    assert "broken.yaml" in out and "severity" in out
    assert "notyaml.yml" in out
    assert "telepathy" in out
    assert "no such file or directory" in out

    data = json.loads(cli("profiles", "validate", "--json", str(bad)).stdout)
    assert data["checked"] == 2 and len(data["issues"]) == 2
    assert all(issue["file"].startswith(str(bad)) for issue in data["issues"])


def test_validate_empty_directory_is_an_issue(cli: Cli, tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli("profiles", "validate", str(empty)).exit_code == 2


def test_new_scaffolds_a_valid_profile(cli: Cli) -> None:
    result = cli(
        "profiles",
        "new",
        "ldap-injection",
        "--category",
        "injection",
        "--severity",
        "high",
    )
    assert result.exit_code == 0, result.stderr
    path = Path("profiles/ldap-injection.yaml")
    profile = load_profile_file(path)
    assert profile.id == "ldap-injection" and profile.category == "injection"
    assert profile.severity.value == "high" and profile.check == "generic"
    assert cli("profiles", "validate", "profiles").exit_code == 0
    # never clobbers without --force
    assert cli("profiles", "new", "ldap-injection").exit_code == 2
    assert cli("profiles", "new", "ldap-injection", "--force").exit_code == 0


def test_new_rejects_bad_ids_and_categories(cli: Cli) -> None:
    for bad in ("Bad", "a", "../escape", "x" * 65, "-lead"):
        assert cli("profiles", "new", bad).exit_code == 2, bad
    assert cli("profiles", "new", "fine-id", "--category", "nope").exit_code == 2
    assert not Path("profiles").exists()


def _write_profile_dir(root: Path) -> Path:
    directory = root / "profiles"
    directory.mkdir()
    (directory / "ldap.yaml").write_text(VALID, encoding="utf-8")
    return directory


def test_list_and_show_read_profile_dirs_from_default_config(
    cli: Cli, _isolated: Path
) -> None:
    _write_profile_dir(_isolated)
    (_isolated / "chaos-kitten.yaml").write_text(
        "version: 1\n"
        "target: {base_url: 'http://localhost:8080', token: '${UNSET_TOKEN}'}\n"
        "scan: {profile_dirs: ['./profiles']}\n",
        encoding="utf-8",
    )
    data = json.loads(cli("profiles", "list", "--json").stdout)
    assert "ldap-injection" in {item["id"] for item in data}
    shown = cli("profiles", "show", "ldap-injection")
    assert shown.exit_code == 0, shown.stderr


def test_profile_dirs_from_explicit_config_and_env_expansion(
    cli: Cli, tmp_path: Path
) -> None:
    directory = _write_profile_dir(tmp_path)
    config = tmp_path / "other.yaml"
    config.write_text("scan:\n  profile_dirs: ['${PROFILE_ROOT}']\n", encoding="utf-8")
    result = cli(
        "profiles",
        "list",
        "--json",
        "-c",
        str(config),
        env={"PROFILE_ROOT": str(directory)},
    )
    assert result.exit_code == 0, result.stderr
    assert "ldap-injection" in {item["id"] for item in json.loads(result.stdout)}


def test_unreadable_default_config_is_a_warning(cli: Cli, _isolated: Path) -> None:
    (_isolated / "chaos-kitten.yaml").write_text("scan: [unclosed\n", encoding="utf-8")
    result = cli("profiles", "list", "--json")
    assert result.exit_code == 0
    assert "ignoring scan.profile_dirs" in result.stderr
    assert json.loads(result.stdout)


def test_bad_explicit_config_is_an_error(cli: Cli, tmp_path: Path) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text("scan: {profile_dirs: ./profiles}\n", encoding="utf-8")
    result = cli("profiles", "list", "-c", str(config))
    assert result.exit_code == 2
    assert "profile_dirs must be a list" in result.stderr
    missing = cli("profiles", "list", "-c", str(tmp_path / "nope.yaml"))
    assert missing.exit_code == 2
