"""ServerSettings: defaults, validation and the bind/host rules."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from chaos_kitten.exceptions import ConfigError
from chaos_kitten.server.settings import (
    DEV_ORIGINS,
    LOOPBACK_NAMES,
    TOKEN_ENV,
    ServerSettings,
    default_cors_origins,
    is_loopback_host,
    url_host,
)


def test_defaults_are_local_and_closed() -> None:
    settings = ServerSettings()
    assert settings.host == "127.0.0.1"
    assert settings.port == 8484
    assert settings.token is None and not settings.auth_required
    assert settings.max_concurrent_scans == 2
    assert settings.cors_origins == []
    assert settings.heartbeat_interval == 15.0
    assert settings.trusted_host_names() == LOOPBACK_NAMES


def test_dev_mode_allows_the_vite_dev_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHAOS_KITTEN_DEV", "1")
    assert ServerSettings().cors_origins == list(DEV_ORIGINS)
    assert "http://localhost:5173" in ServerSettings().cors_origins
    assert default_cors_origins({"CHAOS_KITTEN_DEV": "0"}) == []
    assert default_cors_origins({}) == []


@pytest.mark.parametrize("value", ["", "   ", None])
def test_blank_token_means_no_auth(value: str | None) -> None:
    assert ServerSettings(token=value).token is None  # type: ignore[arg-type]


def test_token_is_secret_and_stripped() -> None:
    settings = ServerSettings(token="  abc123  ")  # type: ignore[arg-type]
    assert settings.token_value == "abc123"
    assert settings.auth_required
    assert "abc123" not in repr(settings)
    assert ServerSettings(token=SecretStr("x1")).token_value == "x1"


@pytest.mark.parametrize("bad", ["two words", "line\nbreak", "tab\tx"])
def test_token_rejects_whitespace_and_control_characters(bad: str) -> None:
    with pytest.raises(ValidationError):
        ServerSettings(token=bad)  # type: ignore[arg-type]


def test_cors_origins_are_normalised() -> None:
    settings = ServerSettings(
        cors_origins=["http://LOCALHOST:5173/", "https://a.example"]
    )
    assert settings.cors_origins == ["http://localhost:5173", "https://a.example"]


@pytest.mark.parametrize(
    "origin",
    ["*", "ftp://x.example", "http://x.example/path", "http://u:p@x.example", "x"],
)
def test_cors_origins_reject_wildcards_and_non_origins(origin: str) -> None:
    with pytest.raises(ValidationError):
        ServerSettings(cors_origins=[origin])


def test_unknown_settings_are_rejected() -> None:
    with pytest.raises(ValidationError):
        ServerSettings(tokn="x")  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "localhost", "::1", "[::1]", "127.8.9.1"]
)
def test_loopback_binds_without_token_are_fine(host: str) -> None:
    ServerSettings(host=host).check_bind()


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.20", "example.com"])
def test_non_loopback_bind_without_token_is_refused(host: str) -> None:
    with pytest.raises(ConfigError) as info:
        ServerSettings(host=host).check_bind()
    assert TOKEN_ENV in (info.value.hint or "")
    assert "--token" in (info.value.hint or "")


def test_non_loopback_bind_with_token_is_allowed() -> None:
    settings = ServerSettings(host="0.0.0.0", token="s3cret")  # type: ignore[arg-type]
    settings.check_bind()
    assert settings.trusted_host_names() is None  # any Host header: the token protects


def test_allowed_hosts_override() -> None:
    settings = ServerSettings(allowed_hosts=["Kitten.LOCAL", "[::1]"])
    assert settings.trusted_host_names() == frozenset({"kitten.local", "::1"})


def test_public_url_and_url_host() -> None:
    assert (
        ServerSettings(host="0.0.0.0", port=9000).public_url()
        == "http://127.0.0.1:9000/"
    )
    assert ServerSettings(host="::1").public_url(1234) == "http://[::1]:1234/"
    assert url_host("::1") == "[::1]"
    assert url_host("localhost") == "localhost"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("127.0.0.1", True),
        ("localhost", True),
        ("app.localhost", True),
        ("[::1]", True),
        ("0.0.0.0", False),
        ("10.0.0.1", False),
        ("localhost.evil.example", False),
        ("not a host", False),
    ],
)
def test_is_loopback_host(host: str, expected: bool) -> None:
    assert is_loopback_host(host) is expected


def test_data_and_static_dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert ServerSettings(data_dir=tmp_path / "d").resolved_data_dir() == (
        tmp_path / "d"
    )
    monkeypatch.setenv("CHAOS_KITTEN_HOME", str(tmp_path / "home"))
    assert ServerSettings().resolved_data_dir() == (tmp_path / "home").resolve()
    default_static = ServerSettings().resolved_static_dir()
    assert default_static.name == "static" and default_static.parent.name == "server"
    assert (
        ServerSettings(static_dir=tmp_path).resolved_static_dir() == tmp_path.resolve()
    )
