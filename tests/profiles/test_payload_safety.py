"""Security tests: payloads must be non-destructive and never target third parties.

Target responses and specs are hostile, and so are the payloads we ship: a
scanner that quietly carries a ``DROP TABLE`` or beacons to a real domain is a
liability. These tests enforce the safety contract for the whole built-in
library.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import Any

from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.profiles import load_profiles, load_wordlist

# Heuristic for payloads that write, delete or destroy data / shut things down.
DESTRUCTIVE_RE = re.compile(
    r"(?i)(\b(DROP|DELETE|TRUNCATE|INSERT|UPDATE)\b|rm\s+-rf|\bshutdown\b|\breboot\b"
    r"|\bxp_cmdshell\b|\bFLUSHALL\b|\bformat\s+c:)",
)

# Hosts a payload is allowed to name: reserved documentation/test space, the
# loopback addresses, and the link-local cloud-metadata endpoints (included
# only as detection signatures, never attacker-controlled).
_ALLOWED_EXACT = {
    "localhost",
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "169.254.169.254",
    "metadata.google.internal",
    "2130706433",  # decimal 127.0.0.1
    "0x7f000001",  # hex 127.0.0.1
    "www.w3.org",  # XInclude / XML namespace identifier (never fetched)
}
_ALLOWED_SUFFIX = (".example.com", ".example.org", ".example.net", ".invalid")
_ALLOWED_DOMAIN = {"example.com", "example.org", "example.net"}

URL_RE = re.compile(r"https?://([^/\s\"'<>]+)", re.I)


def _all_profiles() -> list[AttackProfile]:
    from chaos_kitten.profiles import builtin_profile_dir

    ids = [
        e.name[:-5]
        for e in builtin_profile_dir().iterdir()
        if e.name.endswith(".yaml")
    ]
    return load_profiles(include=ids)


def _iter_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _iter_strings(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_strings(item)
    else:
        yield str(value)


def _host_allowed(host: str) -> bool:
    host = host.split("@")[-1]  # drop userinfo
    host = host.split(":")[0]  # drop port (not for bracketed IPv6)
    host = host.strip("[]").lower()
    host = re.sub(r"%[0-9a-f]{2}", "", host)  # strip percent-encoding noise
    if not host:
        return True
    if host in _ALLOWED_EXACT or host in _ALLOWED_DOMAIN:
        return True
    if host.endswith(_ALLOWED_SUFFIX):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def test_no_unmarked_destructive_payload() -> None:
    offenders = []
    for p in _all_profiles():
        for payload in p.payloads:
            if payload.destructive:
                continue
            for text in _iter_strings(payload.value):
                if DESTRUCTIVE_RE.search(text):
                    offenders.append((p.id, text))
    assert not offenders, f"unmarked destructive payloads: {offenders}"


def test_destructive_payloads_only_when_marked() -> None:
    # Positive control: the one destructive payload we ship (billion laughs)
    # is explicitly flagged.
    marked = [
        (p.id, pl.value)
        for p in _all_profiles()
        for pl in p.payloads
        if pl.destructive
    ]
    assert any(p_id == "xxe" for p_id, _ in marked)


def test_default_profiles_have_safe_payloads_available() -> None:
    # A default-enabled injection profile may ship a *marked* destructive
    # payload (the planner filters it without --allow-destructive), but it must
    # also carry at least one non-destructive payload so it does useful work in
    # the safe default configuration.
    for p in load_profiles():
        if not p.payloads:
            continue
        assert any(not pl.destructive for pl in p.payloads), (
            f"default profile {p.id} has only destructive payloads"
        )


def test_no_third_party_hosts_in_payloads() -> None:
    offenders = []
    for p in _all_profiles():
        for payload in p.payloads:
            for text in _iter_strings(payload.value):
                for match in URL_RE.finditer(text):
                    host = match.group(1)
                    if not _host_allowed(host):
                        offenders.append((p.id, host))
    assert not offenders, f"payloads name disallowed hosts: {offenders}"


def test_no_third_party_hosts_in_options() -> None:
    offenders = []
    for p in _all_profiles():
        for text in _iter_strings(p.options):
            for match in URL_RE.finditer(text):
                host = match.group(1)
                if not _host_allowed(host):
                    offenders.append((p.id, host))
    assert not offenders, f"options name disallowed hosts: {offenders}"


def test_bundled_fuzz_wordlist_is_non_destructive() -> None:
    # The fuzz corpus is sent verbatim, so it must be free of destructive tokens.
    for entry in load_wordlist("fuzz_strings"):
        assert not DESTRUCTIVE_RE.search(entry), f"destructive fuzz entry: {entry!r}"


def test_bundled_fuzz_wordlist_no_third_party_hosts() -> None:
    for entry in load_wordlist("fuzz_strings"):
        for match in URL_RE.finditer(entry):
            assert _host_allowed(match.group(1)), f"fuzz host: {match.group(1)}"
