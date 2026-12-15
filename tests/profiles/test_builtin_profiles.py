"""Quality and metadata assertions over the whole built-in profile library."""

from __future__ import annotations

import re

import pytest

from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.profile import AttackProfile

# A profile for each built-in check id that warrants one must ship. ``generic``
# is covered by at least one matcher-driven profile.
EXPECTED_CHECKS = {
    "sqli",
    "nosqli",
    "xss",
    "ssti",
    "xxe",
    "path_traversal",
    "command_injection",
    "ssrf",
    "open_redirect",
    "generic",
    "auth_missing",
    "bola",
    "mass_assignment",
    "cors",
    "http_methods",
    "rate_limit",
    "jwt",
    "race",
    "fuzz",
    "prompt_injection",
    "mcp_auth_missing",
}
#: Passive checks with no profile: they run on every response.
EXPECTED_PASSIVE_CHECKS = {"mcp_tool_poisoning", "mcp_dangerous_capability"}

OWASP_RE = re.compile(r"^(API([1-9]|10):2023|A(0[1-9]|10):2021|LLM(0[1-9]|10):2025)\b")
CWE_RE = re.compile(r"^CWE-\d+$")


def _profile_ids(all_builtin: list[AttackProfile]) -> list[str]:
    return [p.id for p in all_builtin]


def test_every_expected_check_has_a_profile(all_builtin: list[AttackProfile]) -> None:
    present = {p.check for p in all_builtin}
    missing = EXPECTED_CHECKS - present
    assert not missing, f"no built-in profile for checks: {sorted(missing)}"


def test_mcp_passive_checks_are_registered() -> None:
    from chaos_kitten.detection import registry

    passive = {check.id for check in registry.passive_checks()}
    assert EXPECTED_PASSIVE_CHECKS <= passive


def test_agentic_profiles_carry_their_owasp_ids(
    all_builtin: list[AttackProfile],
) -> None:
    by_id = {p.id: p for p in all_builtin}
    assert by_id["prompt-injection"].check == "prompt_injection"
    assert any(o.startswith("LLM01:2025") for o in by_id["prompt-injection"].owasp)
    assert by_id["mcp-auth-missing"].check == "mcp_auth_missing"
    assert any(o.startswith("API2:2023") for o in by_id["mcp-auth-missing"].owasp)


@pytest.mark.parametrize("field", ["cwe", "owasp"])
def test_metadata_present(all_builtin: list[AttackProfile], field: str) -> None:
    for p in all_builtin:
        assert getattr(p, field), f"{p.id} is missing {field}"


def test_cwe_format(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        for cwe in p.cwe:
            assert CWE_RE.match(cwe), f"{p.id} bad CWE {cwe!r}"


def test_owasp_ids_recognised(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert any(OWASP_RE.match(o) for o in p.owasp), (
            f"{p.id} has no recognised OWASP id in {p.owasp}"
        )
        # at least one OWASP API Top 10 (2023) mapping where applicable
        assert any(o.startswith("API") for o in p.owasp), (
            f"{p.id} lacks an OWASP API:2023 mapping"
        )


def test_remediation_is_substantial(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert len(p.remediation.strip()) >= 80, f"{p.id} remediation too thin"


def test_references_look_like_urls(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert p.references
        for ref in p.references:
            assert ref.startswith("http"), f"{p.id} ref not a URL: {ref!r}"


def test_tags_present(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert p.tags, f"{p.id} has no tags"


def test_injection_checks_have_payloads(all_builtin: list[AttackProfile]) -> None:
    injection_checks = {
        "sqli",
        "nosqli",
        "xss",
        "ssti",
        "xxe",
        "path_traversal",
        "command_injection",
        "ssrf",
        "open_redirect",
        "prompt_injection",
    }
    for p in all_builtin:
        if p.check in injection_checks:
            assert p.payloads, f"{p.id} ({p.check}) has no payloads"


def test_all_regexes_compile(all_builtin: list[AttackProfile]) -> None:
    # Matchers compile at validation time; assert again defensively so a future
    # edit that slips an uncompilable pattern past is caught here too.
    for p in all_builtin:
        for m in p.matchers:
            if m.type == "regex":
                for v in m.values:
                    re.compile(str(v))


def test_generic_profiles_not_status_only(all_builtin: list[AttackProfile]) -> None:
    # The planning rule: a status-only generic matcher set must be severity
    # info. Assert no generic profile relies solely on status matchers unless
    # it is severity info.
    for p in all_builtin:
        if p.check != "generic":
            continue
        assert p.matchers, f"{p.id} generic profile has no matchers"
        only_status = all(m.type == "status" for m in p.matchers)
        if only_status:
            assert p.severity == Severity.INFO, (
                f"{p.id} is status-only but not severity info"
            )


def test_disabled_profiles_are_sensitive(all_builtin: list[AttackProfile]) -> None:
    # Anything disabled by default should be the intrusive / experimental set.
    disabled = {p.id for p in all_builtin if not p.default_enabled}
    assert disabled == {"race", "fuzz", "deserialization"}, (
        f"unexpected disabled-by-default set: {sorted(disabled)}"
    )


def test_experimental_profiles_disabled(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        if p.experimental:
            assert not p.default_enabled, (
                f"{p.id} is experimental but enabled by default"
            )


def test_confidence_values_valid(all_builtin: list[AttackProfile]) -> None:
    for p in all_builtin:
        assert isinstance(p.confidence, Confidence)


def test_referenced_wordlists_exist(all_builtin: list[AttackProfile]) -> None:
    from chaos_kitten.profiles import load_wordlist

    for p in all_builtin:
        name = p.options.get("wordlist")
        if name:
            assert load_wordlist(str(name)), f"{p.id} wordlist {name!r} empty/missing"


def test_injection_profiles_have_enough_payloads(
    all_builtin: list[AttackProfile],
) -> None:
    # intensity=low sends the first 3 payloads, so injection profiles should
    # carry at least that many to remain useful at the lowest setting.
    injection_checks = {
        "sqli",
        "nosqli",
        "xss",
        "ssti",
        "xxe",
        "path_traversal",
        "command_injection",
        "ssrf",
        "open_redirect",
        "prompt_injection",
    }
    for p in all_builtin:
        if p.check in injection_checks:
            assert len(p.payloads) >= 3, f"{p.id} has fewer than 3 payloads"
