"""Redactor: secrets masked, payloads preserved."""

from __future__ import annotations

import random
import string

import pytest

from chaos_kitten.http.redaction import (
    REDACTED,
    Redactor,
    config_secrets,
    is_sensitive_header,
    is_sensitive_key,
)
from chaos_kitten.models.http import (
    FormBody,
    JsonBody,
    RawBody,
    RequestRecord,
    RequestSpec,
)

from .conftest import make_config

PAYLOADS = [
    "' OR 1=1--",
    "../../etc/passwd",
    "%2e%2e%2f",
    "<script>alert(1)</script>",
    "{{7*1337}}",
    ";echo ck$((7*191))",
    '{"$ne": null}',
    "Bearer null",
]


@pytest.mark.parametrize(
    ("name", "sensitive"),
    [
        ("Authorization", True),
        ("Proxy-Authorization", True),
        ("Cookie", True),
        ("X-API-Key", True),
        ("x-auth-token", True),
        ("X-Session-Id", True),
        ("Content-Type", False),
        ("X-Forwarded-For", False),
        ("Accept", False),
    ],
)
def test_sensitive_headers(name: str, sensitive: bool) -> None:
    assert is_sensitive_header(name) is sensitive


@pytest.mark.parametrize(
    ("name", "sensitive"),
    [
        ("password", True),
        ("api-key", True),
        ("apikey", True),
        ("API_KEY", True),
        ("access_token", True),
        ("client_secret", True),
        ("user_password", True),
        ("tokenizer", False),
        ("secretary", False),
        ("username", False),
    ],
)
def test_sensitive_keys(name: str, sensitive: bool) -> None:
    assert is_sensitive_key(name) is sensitive


def test_known_secrets_redacted_everywhere_including_encoded() -> None:
    secret = "s3cr3t/value+with=chars"
    r = Redactor([secret])
    assert secret not in r.redact_text(f"token={secret}&x=1")
    assert "s3cr3t%2Fvalue" not in r.redact_text("q=s3cr3t%2Fvalue%2Bwith%3Dchars")
    assert REDACTED in r.redact_text(f"Authorization: Bearer {secret}")


def test_short_secrets_only_redacted_as_whole_values() -> None:
    r = Redactor(["pass"])
    assert r.redact_value("pass") == REDACTED
    assert r.redact_text("password=pass") == "password=pass"  # no substring mangling


@pytest.mark.parametrize("payload", PAYLOADS)
def test_payloads_are_never_redacted(payload: str) -> None:
    r = Redactor(["a-real-secret-value"])
    assert r.redact_text(payload) == payload
    assert r.redact_value(payload) == payload


def test_jwt_signature_masked_claims_kept() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    out = Redactor().redact_text(f"Bearer {jwt}")
    assert "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." in out
    assert "dozjgNry" not in out
    # alg=none tokens (empty signature) are evidence and stay intact
    forged = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."
    assert Redactor().redact_text(forged) == forged


def test_aws_keys_and_private_keys_masked() -> None:
    r = Redactor()
    assert "AKIAABCDEFGHIJKLMNOP" not in r.redact_text("key=AKIAABCDEFGHIJKLMNOP")
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    assert "MIIEow" not in r.redact_text(f"x {pem} y")


def test_redact_header_keeps_scheme() -> None:
    r = Redactor()
    assert (
        r.redact_header("Authorization", "Bearer abc", credential=True)
        == f"Bearer {REDACTED}"
    )
    assert r.redact_header("X-Api-Key", "k123", credential=True) == REDACTED
    assert r.redact_header("X-Forwarded-For", "1.2.3.4") == "1.2.3.4"


def test_redact_spec_masks_secrets_but_returns_same_object_when_clean() -> None:
    secret = "topsecretpassword"
    r = Redactor([secret])
    clean = RequestSpec(
        method="POST", path="/x", body=JsonBody(value={"q": "' OR 1=1--"})
    )
    assert r.redact_spec(clean) is clean
    dirty = RequestSpec(
        method="POST",
        path="/login",
        headers={"X-Thing": secret},
        query=[("p", secret)],
        body=JsonBody(value={"user": "admin", "password": secret, "n": [secret, 1]}),
    )
    red = r.redact_spec(dirty)
    assert secret not in red.model_dump_json()
    assert red.body is not None and red.body.value["user"] == "admin"  # type: ignore[union-attr]
    form = r.redact_spec(
        RequestSpec(method="POST", path="/", body=FormBody(fields=[("p", secret)]))
    )
    raw = r.redact_spec(
        RequestSpec(method="POST", path="/", body=RawBody(content=f"<p>{secret}</p>"))
    )
    assert secret not in form.model_dump_json() and secret not in raw.model_dump_json()


def test_redact_record() -> None:
    secret = "verysecrettoken123"
    record = RequestRecord(
        method="GET",
        url=f"http://h/x?k={secret}",
        headers=[("X-Token", secret), ("X-Payload", "' OR 1=1--")],
        body=f"secret={secret}",
    )
    red = Redactor([secret]).redact_record(record)
    assert secret not in red.model_dump_json()
    assert ("X-Payload", "' OR 1=1--") in red.headers


def test_config_secrets_collects_everything() -> None:
    cfg = make_config(
        target={
            "base_url": "http://api.test",
            "headers": {"Authorization": "Bearer statictoken", "X-Tenant": "acme"},
        },
        auth={
            "identities": {
                "default": {"type": "bearer", "token": "tok-default-123"},
                "b": {"type": "basic", "username": "bob", "password": "bobspassword"},
                "k": {"type": "api_key", "name": "X-Key", "value": "apikeyvalue"},
                "c": {"type": "cookie", "cookies": {"sid": "cookievalue"}},
                "o": {
                    "type": "oauth2_client_credentials",
                    "token_url": "https://auth.test/token",
                    "client_id": "cid",
                    "client_secret": "clientsecretvalue",
                },
                "l": {
                    "type": "login",
                    "login": {
                        "path": "/login",
                        "body": {"user": "u", "password": "loginpassword"},
                    },
                    "totp_secret": "JBSWY3DPEHPK3PXP",
                },
            }
        },
    )
    secrets = set(config_secrets(cfg))
    for expected in (
        "Bearer statictoken",
        "statictoken",
        "tok-default-123",
        "bobspassword",
        "apikeyvalue",
        "cookievalue",
        "clientsecretvalue",
        "loginpassword",
        "JBSWY3DPEHPK3PXP",
    ):
        assert expected in secrets
    assert "acme" not in secrets and "u" not in secrets


def test_property_random_secrets_never_survive() -> None:
    rng = random.Random(1234)
    alphabet = string.ascii_letters + string.digits + "-_.~!$&'()*+,;=:@/?%"
    for _ in range(200):
        secret = "".join(rng.choice(alphabet) for _ in range(rng.randint(8, 40)))
        r = Redactor([secret])
        text = f"prefix {secret} middle {secret}suffix"
        assert secret not in r.redact_text(text)
