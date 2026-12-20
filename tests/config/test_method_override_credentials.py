"""Credentials named like an HTTP method override are refused at config load.

In non-destructive mode an ``api_key``, ``cookie`` or ``login`` identity whose
credential is named ``X-HTTP-Method-Override``, ``_method`` and the like, or
a ``target.headers`` override to ``DELETE``/``PURGE``, would turn every
request into a delete on frameworks that honour overrides (Rails, Laravel,
Express, Symfony). The config is rejected; destructive mode accepts it.
"""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from chaos_kitten.config.loader import build_config
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import ConfigError

TARGET = {"base_url": "http://127.0.0.1:8000"}


def identity(**fields: Any) -> dict[str, Any]:
    return {"target": TARGET, "auth": {"identities": {"default": fields}}}


REFUSED: dict[str, dict[str, Any]] = {
    "api-key-header": identity(
        type="api_key", name="X-HTTP-Method-Override", value="DELETE"
    ),
    "api-key-header-case": identity(
        type="api_key", name=" x-http-method ", value="anything"
    ),
    "api-key-query": identity(
        type="api_key", name="_method", value="DELETE", location="query"
    ),
    "api-key-query-encoded": identity(
        type="api_key", name="%5Fmethod", value="DELETE", location="query"
    ),
    "api-key-cookie": identity(
        type="api_key", name="_HttpMethod", value="DELETE", location="cookie"
    ),
    "cookie": identity(type="cookie", cookies={"sid": "s", "_method": "DELETE"}),
    "login-header": identity(
        type="login",
        login={"path": "/login", "header_name": "X-Method-Override"},
    ),
    "target-header": {
        "target": {**TARGET, "headers": {"X-HTTP-Method-Override": "delete"}}
    },
    "target-header-list": {
        "target": {**TARGET, "headers": {"X-HTTP-Method": "PURGE, GET"}}
    },
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_override_credentials_are_refused_in_safe_mode(case: str) -> None:
    with pytest.raises(ValidationError, match="non-destructive mode"):
        ChaosKittenConfig.model_validate(REFUSED[case])


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_destructive_mode_accepts_them(case: str) -> None:
    raw = {**REFUSED[case], "safety": {"destructive_mode": True}}
    assert ChaosKittenConfig.model_validate(raw).safety.destructive_mode


def test_the_loader_reports_a_config_error() -> None:
    with pytest.raises(ConfigError, match="HTTP method override"):
        build_config(REFUSED["api-key-header"])


@pytest.mark.parametrize(
    "raw",
    [
        identity(type="api_key", name="X-API-Key", value="k"),
        identity(type="api_key", name="method", value="DELETE", location="query"),
        identity(type="cookie", cookies={"session": "s"}),
        identity(type="login", login={"path": "/login"}),
        identity(type="bearer", token="t", name="_method"),  # name unused by bearer
        {"target": {**TARGET, "headers": {"X-HTTP-Method-Override": "PATCH"}}},
        {"target": {**TARGET, "headers": {"X-Tenant": "DELETE"}}},
    ],
)
def test_ordinary_credentials_are_accepted(raw: dict[str, Any]) -> None:
    ChaosKittenConfig.model_validate(raw)
