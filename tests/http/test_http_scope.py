"""ScopePolicy: host allowlist, wildcard rules, metadata denial, parser tricks."""

from __future__ import annotations

import httpx
import pytest

from chaos_kitten.exceptions import ConfigError, ScopeError
from chaos_kitten.http.scope import (
    ScopePolicy,
    is_metadata_host,
    parse_ip,
    parse_scope_entry,
    same_origin,
)


@pytest.fixture
def policy() -> ScopePolicy:
    return ScopePolicy(
        "https://api.example.com:8443/v1",
        ["*.example.org", "static.example.net", "admin.example.net:9000", "10.0.0.0/8"],
    )


@pytest.mark.parametrize(
    ("url", "allowed"),
    [
        ("https://api.example.com:8443/v1/users", True),  # target, target port
        ("http://api.example.com/x", True),  # target host, default port
        ("https://API.Example.COM./x", True),  # case + trailing dot
        ("https://api.example.com:6379/", False),  # other port of the target
        ("https://evil.com/x", False),
        ("https://api.example.com.evil.com/", False),
        ("https://a.example.org/", True),  # wildcard subdomain
        ("https://a.b.example.org/", True),
        ("https://example.org/", False),  # wildcard does not cover the apex
        ("https://badexample.org/", False),
        ("https://static.example.net:1234/", True),  # bare host: any port
        ("https://admin.example.net:9000/", True),
        ("https://admin.example.net/", False),  # host:port entry: that port only
        ("http://10.1.2.3/", True),  # CIDR
        ("http://11.0.0.1/", False),
        ("ftp://api.example.com/", False),  # scheme
        ("file:///etc/passwd", False),
        ("javascript:alert(1)", False),
        (
            "http://evil.com\\@api.example.com/",
            True,
        ),  # httpx sends this to api.example.com
        ("http://api.example.com@evil.com/", False),  # ... and this to evil.com
        ("not a url at all", False),
    ],
)
def test_check_table(policy: ScopePolicy, url: str, allowed: bool) -> None:
    assert policy.check(url).allowed is allowed, policy.check(url).reason


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://[fd00:ec2::254]/latest/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://METADATA.GOOGLE.INTERNAL./",
        "http://100.100.100.200/latest/meta-data",
        "http://2852039166/",  # decimal 169.254.169.254
        "http://0xa9fea9fe/",  # hex
        "http://0251.0376.0251.0376/",  # octal
        "http://169.254.43518/",  # short form
        "http://[::ffff:169.254.169.254]/",  # IPv4-mapped IPv6
        "http://[64:ff9b::a9fe:a9fe]/",  # NAT64
        "http://[2002:a9fe:a9fe::1]/",  # 6to4
        "http://[fe80::1]/",
    ],
)
def test_metadata_always_blocked_even_with_wildcard_scope(url: str) -> None:
    policy = ScopePolicy("https://api.example.com", ["*", "169.254.0.0/16"])
    decision = policy.check(url)
    assert not decision.allowed
    # httpx refuses some legacy spellings outright; either way nothing is sent.
    assert "metadata" in decision.reason or decision.reason == "invalid URL"


def test_metadata_allowed_only_when_listed_exactly() -> None:
    policy = ScopePolicy("https://api.example.com", ["169.254.169.254"])
    assert policy.check("http://169.254.169.254/latest").allowed
    assert not policy.check("http://169.254.169.253/").allowed


def test_metadata_allowed_when_it_is_the_target() -> None:
    policy = ScopePolicy("http://169.254.169.254")
    assert policy.check("http://169.254.169.254/latest").allowed


def test_default_scope_is_target_only() -> None:
    policy = ScopePolicy("http://localhost:5000")
    assert policy.check("http://localhost:5000/api").allowed
    assert not policy.check("http://localhost:6379/").allowed
    assert not policy.check("http://127.0.0.2:5000/").allowed


def test_ip_target_matches_alternate_spellings() -> None:
    policy = ScopePolicy("http://127.0.0.1:8080")
    assert policy.check("http://2130706433:8080/").allowed


def test_require_raises_scope_error() -> None:
    policy = ScopePolicy("https://api.example.com")
    assert policy.require("https://api.example.com/x").host == "api.example.com"
    with pytest.raises(ScopeError):
        policy.require("https://evil.example.com/")


def test_decision_hides_userinfo() -> None:
    policy = ScopePolicy("https://api.example.com")
    decision = policy.check("https://user:hunter2@evil.com/")
    assert "hunter2" not in decision.url


@pytest.mark.parametrize("entry", ["", "*.", "http://", "300.1.1.1/40", "exa mple.com"])
def test_invalid_entries_raise_config_error(entry: str) -> None:
    with pytest.raises(ConfigError):
        parse_scope_entry(entry)


def test_url_entry_is_reduced_to_host() -> None:
    rule = parse_scope_entry("https://docs.example.com/openapi.json")
    assert rule.kind == "host" and rule.host == "docs.example.com" and rule.port is None


def test_invalid_target_rejected() -> None:
    with pytest.raises(ConfigError):
        ScopePolicy("ftp://x")


def test_parse_ip_and_metadata_helpers() -> None:
    assert str(parse_ip("0x7f.1")) == "127.0.0.1"
    assert parse_ip("example.com") is None
    assert is_metadata_host("169.254.169.254")
    assert is_metadata_host("0251.0376.0251.0376")
    assert not is_metadata_host("8.8.8.8")


def test_same_origin() -> None:
    a = httpx.URL("https://api.example.com/x")
    assert same_origin(a, httpx.URL("https://api.example.com:443/y"))
    assert not same_origin(a, httpx.URL("http://api.example.com/x"))
    assert not same_origin(a, httpx.URL("https://other.example.com/x"))
