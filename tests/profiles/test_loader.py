"""Tests for the profile loader public API."""

from __future__ import annotations

from pathlib import Path

import pytest

from chaos_kitten.exceptions import ProfileError
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.profiles import (
    VALID_CHECKS,
    ProfileIssue,
    builtin_profile_dir,
    load_profile_file,
    load_profiles,
    load_wordlist,
    validate_profile_dir,
)

# ----------------------------------------------------------------- builtin load


def test_builtin_dir_exists() -> None:
    d = builtin_profile_dir()
    assert d.is_dir()
    assert any(e.name.endswith(".yaml") for e in d.iterdir())


def test_default_load_returns_only_default_enabled(
    all_builtin: list[AttackProfile],
) -> None:
    defaults = load_profiles()
    assert defaults, "default load should not be empty"
    assert all(p.default_enabled for p in defaults)
    # The disabled-by-default profiles must be absent from the default set.
    default_ids = {p.id for p in defaults}
    disabled = {p.id for p in all_builtin if not p.default_enabled}
    assert disabled, "fixture should include some disabled profiles"
    assert default_ids.isdisjoint(disabled)


def test_every_builtin_loads_and_validates(
    all_builtin: list[AttackProfile], builtin_ids: list[str]
) -> None:
    assert len(all_builtin) == len(builtin_ids)
    for p in all_builtin:
        assert p.schema_version == 2
        assert p.name and p.description and p.remediation
        assert p.references, f"{p.id} has no references"


def test_builtin_ids_unique(all_builtin: list[AttackProfile]) -> None:
    ids = [p.id for p in all_builtin]
    assert len(ids) == len(set(ids))


def test_builtin_checks_are_valid(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert p.check in VALID_CHECKS, f"{p.id} uses unknown check {p.check!r}"


def test_builtin_result_is_sorted_by_id() -> None:
    defaults = load_profiles()
    ids = [p.id for p in defaults]
    assert ids == sorted(ids)


# -------------------------------------------------------------- selection logic


def test_include_by_id(all_builtin: list[AttackProfile]) -> None:
    got = load_profiles(include=["sqli"])
    assert [p.id for p in got] == ["sqli"]


def test_include_by_category() -> None:
    got = load_profiles(include=["injection"])
    assert got
    # Selector matches id, category or tag, so every result matches "injection".
    assert all(p.matches_selector("injection") for p in got)
    assert "sqli" in {p.id for p in got}
    # access-control profiles (bola) are not in the injection selection.
    assert "bola" not in {p.id for p in got}


def test_include_by_tag() -> None:
    got = load_profiles(include=["owasp-api1"])
    assert {p.id for p in got} == {"bola"}


def test_include_opts_in_disabled_profile() -> None:
    # 'race' is default_enabled: false but an explicit include selects it.
    got = load_profiles(include=["race"])
    assert [p.id for p in got] == ["race"]


def test_exclude_removes_profiles() -> None:
    got = load_profiles(exclude=["sqli"])
    assert "sqli" not in {p.id for p in got}
    # everything else default-enabled is still present
    assert "xss" in {p.id for p in got}


def test_exclude_by_category() -> None:
    got = load_profiles(exclude=["injection"])
    assert all(p.category != "injection" for p in got)


def test_include_unknown_selector_yields_nothing() -> None:
    assert load_profiles(include=["does-not-exist"]) == []


# ------------------------------------------------------------------- extra dirs


def test_extra_dir_adds_profile(valid_extra_dir: Path) -> None:
    got = load_profiles(extra_dirs=[valid_extra_dir], include=["custom-sqli"])
    assert [p.id for p in got] == ["custom-sqli"]


def test_extra_dir_overrides_builtin_by_id(override_dir: Path) -> None:
    base = load_profiles(include=["sqli"])[0]
    assert base.severity.value == "critical"
    overridden = load_profiles(extra_dirs=[override_dir], include=["sqli"])
    assert len(overridden) == 1
    assert overridden[0].severity.value == "low"
    assert overridden[0].name == "Overridden SQLi"


def test_strict_raises_on_invalid_extra_dir(tmp_path: Path) -> None:
    d = tmp_path / "bad"
    d.mkdir()
    (d / "x.yaml").write_text("id: 1\nnot: valid\n", encoding="utf-8")
    with pytest.raises(ProfileError):
        load_profiles(extra_dirs=[d], strict=True)


def test_non_strict_skips_invalid_extra_dir(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    d = tmp_path / "bad"
    d.mkdir()
    (d / "x.yaml").write_text("id: 1\nnot: valid\n", encoding="utf-8")
    # Built-ins still load; the bad file is skipped.
    got = load_profiles(extra_dirs=[d], strict=False)
    assert got


# ------------------------------------------------------------ single-file loads


def test_load_profile_file_ok(valid_extra_dir: Path) -> None:
    p = load_profile_file(valid_extra_dir / "custom.yaml")
    assert p.id == "custom-sqli"
    assert p.check == "sqli"


def test_load_profile_file_missing(tmp_path: Path) -> None:
    with pytest.raises(ProfileError) as exc:
        load_profile_file(tmp_path / "nope.yaml")
    assert "not found" in str(exc.value)


def test_invalid_profile_error_has_file_and_field(invalid_file: Path) -> None:
    with pytest.raises(ProfileError) as exc:
        load_profile_file(invalid_file)
    err = exc.value
    assert invalid_file.name in err.message  # file is named
    assert err.hint and "severity" in err.hint  # offending field reported


def test_uncompilable_regex_rejected(bad_regex_file: Path) -> None:
    # A generic profile whose matcher regex does not compile must fail loading
    # (regex compilation happens inside the schema validators).
    with pytest.raises(ProfileError):
        load_profile_file(bad_regex_file)


def test_unknown_check_rejected(tmp_path: Path) -> None:
    p = tmp_path / "unknown.yaml"
    p.write_text(
        "schema_version: 2\n"
        "id: weird\nname: Weird\ncategory: other\ncheck: not_a_check\n"
        "severity: info\ndescription: x\nremediation: y\n"
        'references: ["https://example.com"]\n',
        encoding="utf-8",
    )
    with pytest.raises(ProfileError) as exc:
        load_profile_file(p)
    assert "unknown check" in str(exc.value)


# -------------------------------------------------------------- validate_dir


def test_validate_builtin_dir_clean() -> None:
    issues = validate_profile_dir(str(builtin_profile_dir()))
    assert issues == [], f"built-in profiles should be clean, got: {issues}"


def test_validate_dir_reports_file_and_message(
    tmp_path: Path, valid_extra_dir: Path
) -> None:
    good = (valid_extra_dir / "custom.yaml").read_text(encoding="utf-8")
    (tmp_path / "ok.yaml").write_text(good, encoding="utf-8")
    (tmp_path / "bad.yaml").write_text("id: 2\nnope: true\n", encoding="utf-8")
    issues = validate_profile_dir(tmp_path)
    assert all(isinstance(i, ProfileIssue) for i in issues)
    bad = [i for i in issues if i.file == "bad.yaml"]
    assert bad and bad[0].message


def test_validate_dir_detects_duplicate_ids(
    tmp_path: Path, valid_extra_dir: Path
) -> None:
    text = (valid_extra_dir / "custom.yaml").read_text(encoding="utf-8")
    (tmp_path / "a.yaml").write_text(text, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(text, encoding="utf-8")
    issues = validate_profile_dir(tmp_path)
    assert any("duplicate" in i.message for i in issues)


def test_validate_missing_dir() -> None:
    issues = validate_profile_dir("/no/such/dir/anywhere")
    assert issues and "not a directory" in issues[0].message


def test_validate_empty_dir(tmp_path: Path) -> None:
    issues = validate_profile_dir(tmp_path)
    assert any("no profile files" in i.message for i in issues)


# ---------------------------------------------------------------- wordlists


@pytest.mark.parametrize("name", ["common_passwords", "subdomains", "fuzz_strings"])
def test_load_wordlist(name: str) -> None:
    wl = load_wordlist(name)
    assert isinstance(wl, list)
    assert wl and all(isinstance(x, str) for x in wl)


def test_load_wordlist_strips_comments_and_blanks() -> None:
    wl = load_wordlist("common_passwords")
    assert not any(x.startswith("#") for x in wl)
    assert "" not in wl


def test_load_wordlist_json_with_extension() -> None:
    assert load_wordlist("fuzz_strings.json") == load_wordlist("fuzz_strings")


def test_load_wordlist_missing() -> None:
    with pytest.raises(ProfileError):
        load_wordlist("does-not-exist-wordlist")
