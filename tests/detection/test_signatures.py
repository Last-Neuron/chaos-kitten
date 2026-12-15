"""Unit tests for the pure signature helpers in :mod:`chaos_kitten.detection.signatures`.

These functions are the trust anchors of the active checks, so they are tested
for true positives (every DB engine, file, secret kind) and for the false
positives a security tool must not raise (benign prose, example docs).
"""

from __future__ import annotations

import pytest

from chaos_kitten.detection import signatures as s

MYSQL = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL"
POSTGRES = 'PG::SyntaxError: ERROR: unterminated quoted string at or near "\'"'
MSSQL = "Unclosed quotation mark after the character string ''."
ORACLE = "ORA-00933: SQL command not properly ended"
SQLITE = 'sqlite3.OperationalError: near "foo": syntax error'


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (MYSQL, "MySQL"),
        (POSTGRES, "PostgreSQL"),
        (MSSQL, "Microsoft SQL Server"),
        (ORACLE, "Oracle"),
        (SQLITE, "SQLite"),
    ],
)
def test_find_sql_errors_detects_each_engine(text: str, expected: str) -> None:
    labels = {h.label for h in s.find_sql_errors(text)}
    assert expected in labels


def test_find_sql_errors_ignores_benign_text() -> None:
    assert (
        s.find_sql_errors("Welcome to the product catalog. No SQL here, just shopping.")
        == []
    )


def test_find_sql_errors_does_not_fire_on_the_word_database() -> None:
    assert s.find_sql_errors("Our database of recipes is updated daily.") == []


def test_find_file_signatures_passwd() -> None:
    hits = s.find_file_signatures("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    assert any(h.label == "/etc/passwd" for h in hits)


def test_find_file_signatures_win_ini() -> None:
    hits = s.find_file_signatures("[fonts]\n[extensions]\n[mci extensions]")
    assert hits


def test_find_file_signatures_benign() -> None:
    assert (
        s.find_file_signatures("Just a normal paragraph about cats and roots of trees.")
        == []
    )


def test_find_nosql_errors() -> None:
    assert any(
        h.label == "MongoDB"
        for h in s.find_nosql_errors("MongoError: unknown operator $where")
    )


def test_find_stack_traces_python() -> None:
    trace = 'Traceback (most recent call last):\n  File "app.py", line 10, in <module>\n    raise ValueError'
    assert any(h.label == "Python" for h in s.find_stack_traces(trace))


def test_find_stack_traces_benign() -> None:
    assert s.find_stack_traces("The hike has a steep trace back down the valley.") == []


class TestSecrets:
    def test_detects_aws_access_key(self) -> None:
        hits = s.find_secrets("export AWS_KEY=AKIAIOSFODNN7EXAMPLE")
        assert any(h.kind == "AWS Access Key ID" for h in hits)

    def test_secret_evidence_is_redacted(self) -> None:
        # Even an example key in a docs page is flagged, but never echoed in full.
        hits = s.find_secrets("docs show AKIAIOSFODNN7EXAMPLE as an example")
        assert hits
        for hit in hits:
            assert "AKIAIOSFODNN7EXAMPLE" not in hit.redacted
            assert hit.redacted.startswith("AKIA")

    def test_benign_text_has_no_secrets(self) -> None:
        assert (
            s.find_secrets("the password policy requires 12 characters minimum") == []
        )


class TestRedactSecret:
    def test_long_secret_keeps_edges(self) -> None:
        red = s.redact_secret("AKIAIOSFODNN7EXAMPLE")
        assert red.startswith("AKIA") and red.endswith("MPLE") and "…" in red

    def test_short_secret_fully_masked(self) -> None:
        assert s.redact_secret("abcd") == "[REDACTED]"


class TestSensitiveFields:
    @pytest.mark.parametrize(
        "name", ["password", "password_hash", "ssn", "credit_card", "cvv"]
    )
    def test_sensitive_names(self, name: str) -> None:
        assert s.is_sensitive_field(name)

    @pytest.mark.parametrize("name", ["email", "username", "id", "created_at", "token"])
    def test_non_sensitive_names(self, name: str) -> None:
        assert not s.is_sensitive_field(name)

    def test_case_and_separator_insensitive(self) -> None:
        assert s.is_sensitive_field("passwordHash")
        assert s.is_sensitive_field("Password_Hash")
