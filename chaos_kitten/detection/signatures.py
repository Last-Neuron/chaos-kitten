"""Signature databases for the detection engine.

This module is pure data plus small, side-effect-free matchers. Everything here
is applied to **attacker-influenced response text**, which is untrusted: the
patterns are compiled once, run with :func:`re.Pattern.finditer`/``search`` only
(never ``eval``/``exec``), and the matched text is always redacted before it is
shown in evidence (:func:`redact_secret`). A detector that uses one of these
signatures must additionally require that the signature is *absent from the
benign baseline* before raising a finding — a signature that is always present
(e.g. a docs page that mentions ``PostgreSQL``) is not a vulnerability.

Contents:

* :func:`find_sql_errors` – database error signatures per engine (MySQL,
  PostgreSQL, MSSQL, Oracle, SQLite, plus generic ORM/driver markers).
* :func:`find_stack_traces` – language stack-trace / verbose-error signatures.
* :func:`find_file_signatures` – contents of well-known files proving a file
  read (``/etc/passwd``, ``win.ini``, ``boot.ini``, PHP source, …).
* :func:`find_nosql_errors` – NoSQL (MongoDB-style) driver error signatures.
* :func:`find_secrets` – credential patterns (AWS, GCP, Stripe, GitHub, Slack,
  Google, generic private keys, JWTs) for the passive secrets detector.
* :data:`SENSITIVE_FIELD_NAMES` – JSON keys whose presence in a response body
  is a sensitive-data exposure (password, SSN, card number, …).
* :data:`SERVER_BANNER_RE` – ``Server``/``X-Powered-By`` version banners.
"""

from __future__ import annotations

import re
from typing import Final, NamedTuple


class SignatureHit(NamedTuple):
    """One matched signature: its label (``"SQLite"``) and the matched text."""

    label: str
    matched: str


def _compile(patterns: dict[str, list[str]]) -> tuple[tuple[str, re.Pattern[str]], ...]:
    out: list[tuple[str, re.Pattern[str]]] = []
    for label, pats in patterns.items():
        for pat in pats:
            out.append((label, re.compile(pat, re.IGNORECASE)))
    return tuple(out)


# --------------------------------------------------------------------------- SQL

#: Database error signatures, grouped by engine. Chosen to be specific enough
#: that they do not occur in ordinary API responses (the generic bucket is the
#: broadest and is therefore the weakest signal).
_SQL_ERROR_PATTERNS: Final[dict[str, list[str]]] = {
    "MySQL": [
        r"SQL syntax.{0,40}?MySQL",
        r"you have an error in your SQL syntax",
        r"check the manual that corresponds to your (?:MySQL|MariaDB) server version",
        r"MySqlException",
        r"com\.mysql\.jdbc",
        r"valid MySQL result",
        r"\bWarning.{0,20}?\bmysqli?(?:_|\.)",
        r"MySQLSyntaxErrorException",
        r"Unknown column '[^']+' in 'field list'",
    ],
    "PostgreSQL": [
        r"PostgreSQL.{0,30}?ERROR",
        r"pg_query\(\)",
        r"pg_exec\(\)",
        r"PSQLException",
        r"org\.postgresql\.(?:util\.)?PSQLException",
        r"unterminated quoted string at or near",
        r"syntax error at or near",
        r"PG::(?:Syntax|Undefined|Internal)\w*Error",
    ],
    "Microsoft SQL Server": [
        r"Microsoft SQL (?:Server|Native Client)",
        r"ODBC SQL Server Driver",
        r"SQLServerException",
        r"System\.Data\.SqlClient\.SqlException",
        r"Unclosed quotation mark after the character string",
        r"Incorrect syntax near",
        r"\[SQL Server\]",
        r"mssql_query\(\)",
    ],
    "Oracle": [
        r"\bORA-\d{5}\b",
        r"Oracle error",
        r"oracle\.jdbc\.",
        r"quoted string not properly terminated",
        r"OracleException",
        r"SQL command not properly ended",
    ],
    "SQLite": [
        r"sqlite3\.(?:OperationalError|Warning|DatabaseError|IntegrityError|ProgrammingError)",
        r"SQLite3::SQLException",
        r"\bSQLITE_ERROR\b",
        r"\[SQLITE_ERROR\]",
        r"unrecognized token:",
        r"SQLite/JDBCDriver",
        r"\bnear \".{0,40}?\": syntax error",
        r"no such column:",
    ],
    "generic SQL": [
        r"SQLSTATE\[[0-9A-Z]{5}\]",
        r"\bJDBCException\b",
        r"\bSQLException\b",
        r"Dynamic SQL Error",
        r"org\.hibernate\.(?:exception|QueryException)",
        r"SQL command not properly",
        r"Npgsql\.",
    ],
}
_SQL_ERRORS = _compile(_SQL_ERROR_PATTERNS)


def find_sql_errors(text: str) -> list[SignatureHit]:
    """Return the database-error signatures present in ``text`` (deduped by label)."""
    return _collect(text, _SQL_ERRORS)


# --------------------------------------------------------------------- NoSQL

_NOSQL_ERROR_PATTERNS: Final[dict[str, list[str]]] = {
    "MongoDB": [
        r"MongoError\b",
        r"MongoServerError\b",
        r"com\.mongodb",
        r"BSONError\b",
        r"E11000 duplicate key error",
        r"\$(?:where|regex|ne|gt|lt|in|nin) is not allowed",
        r"can't canonicalize query",
        r"MongoParseError",
        r"CastError:.{0,40}?(?:ObjectId|Number)",
    ],
    "CouchDB": [r"\{\"error\":\"(?:bad_request|query_parse_error)\""],
}
_NOSQL_ERRORS = _compile(_NOSQL_ERROR_PATTERNS)


def find_nosql_errors(text: str) -> list[SignatureHit]:
    """Return the NoSQL driver error signatures present in ``text``."""
    return _collect(text, _NOSQL_ERRORS)


# --------------------------------------------------------------- stack traces

_STACK_TRACE_PATTERNS: Final[dict[str, list[str]]] = {
    "Python": [
        r"Traceback \(most recent call last\):",
        r"File \"[^\"]+\", line \d+, in ",
        r"\b\w+Error: .+",
    ],
    "Java": [
        r"\bat [\w.$]+\([\w.$]+\.java:\d+\)",
        r"Exception in thread \"",
        r"\bjava\.lang\.\w+(?:Exception|Error)\b",
        r"\bcaused by: [\w.$]+(?:Exception|Error)",
    ],
    "PHP": [
        r"(?:Fatal error|Warning|Parse error|Notice):.{0,80}? in .{0,120}?\.php on line \d+",
        r"Stack trace:\s*#0 ",
        r"<b>(?:Fatal error|Warning|Notice)</b>",
    ],
    "Node.js": [
        r"\bat [\w.$ ]+\([^)]*:\d+:\d+\)",
        r"\b(?:ReferenceError|TypeError|RangeError|SyntaxError): .+",
        r"\bat process\._tickCallback",
    ],
    "Ruby": [
        r"\.rb:\d+:in `",
        r"\b(?:NoMethodError|RuntimeError|ActiveRecord::\w+)\b",
    ],
    ".NET": [
        r"\bSystem\.\w+(?:Exception)\b",
        r"\bat [\w.<>]+\(.*?\) in .+?:line \d+",
        r"Microsoft\.AspNetCore\.Diagnostics",
    ],
    "Go": [
        r"\bgoroutine \d+ \[",
        r"^panic: ",
    ],
    "Rails": [
        r"ActionController::\w+",
        r"app/(?:controllers|models|views)/[\w/]+\.rb:\d+",
    ],
}
_STACK_TRACES = _compile(_STACK_TRACE_PATTERNS)


def find_stack_traces(text: str) -> list[SignatureHit]:
    """Return the stack-trace / verbose-error signatures present in ``text``.

    The generic ``\\w+Error`` style patterns are intentionally secondary; a
    detector must still confirm the signature is absent from the baseline.
    """
    return _collect(text, _STACK_TRACES, multiline=True)


# -------------------------------------------------------------- file contents

_FILE_PATTERNS: Final[dict[str, list[str]]] = {
    "/etc/passwd": [r"root:.{0,20}?:0:0:", r"daemon:.{0,20}?:1:1:"],
    "/etc/shadow": [r"root:[!*$][^:]*:\d+:"],
    "/etc/group": [r"root:x:0:(?:\s|$)"],
    "/etc/hosts": [r"127\.0\.0\.1\s+localhost"],
    "Windows win.ini": [r"\[fonts\]", r"\[extensions\]", r"for 16-bit app support"],
    "Windows boot.ini": [r"\[boot loader\]", r"\[operating systems\]"],
    "Windows SAM/registry": [r"\[HKEY_LOCAL_MACHINE"],
    "PHP source": [r"<\?php\b"],
    "SSH private key": [r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"],
}
_FILE_SIGNATURES = _compile(_FILE_PATTERNS)


def find_file_signatures(text: str) -> list[SignatureHit]:
    """Return signatures of well-known file contents present in ``text``."""
    return _collect(text, _FILE_SIGNATURES, multiline=True)


# ------------------------------------------------------------------- secrets


class SecretHit(NamedTuple):
    """A detected secret: its human type, the matched span and a redacted view."""

    kind: str
    matched: str
    redacted: str


_SECRET_PATTERNS: Final[tuple[tuple[str, re.Pattern[str]], ...]] = (
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ASCA)[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", re.compile(r"(?i)aws.{0,24}?(?:secret|private).{0,24}?['\"]([0-9a-zA-Z/+]{40})['\"]")),
    ("GCP API Key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("GCP Service Account", re.compile(r"\"type\":\s*\"service_account\"")),
    ("Stripe Secret Key", re.compile(r"\b[rs]k_(?:live|test)_[0-9a-zA-Z]{10,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b")),
    ("GitHub Fine-grained Token", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{40,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("Slack Webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("Google OAuth Token", re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}\b")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("Twilio API Key", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("SendGrid API Key", re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b")),
)


def redact_secret(value: str) -> str:
    """Mask a secret for evidence: keep a short prefix/suffix, hide the middle.

    ``AKIAIOSFODNN7EXAMPLE`` → ``AKIA…MPLE``. Values of 8 chars or fewer are
    fully masked. Never returns the full secret.
    """
    value = value.strip()
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:4]}…{value[-4:]}"


def find_secrets(text: str) -> list[SecretHit]:
    """Return the credentials/secret patterns present in ``text`` (redacted)."""
    seen: set[tuple[str, str]] = set()
    out: list[SecretHit] = []
    for kind, pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(1) if (pattern.groups and match.group(1)) else match.group(0)
            key = (kind, raw)
            if key in seen:
                continue
            seen.add(key)
            out.append(SecretHit(kind=kind, matched=raw, redacted=redact_secret(raw)))
    return out


# --------------------------------------------------------------- sensitive fields

#: JSON keys whose presence (with a non-empty value) in a response body is a
#: sensitive-data exposure. Deliberately conservative — ``email`` and generic
#: ``token`` are excluded because legitimate endpoints return them.
SENSITIVE_FIELD_NAMES: Final[frozenset[str]] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "password_hash",
        "passwordhash",
        "pwhash",
        "hashed_password",
        "ssn",
        "social_security_number",
        "socialsecuritynumber",
        "credit_card",
        "creditcard",
        "card_number",
        "cardnumber",
        "ccnumber",
        "cc_number",
        "cvv",
        "cvc",
        "card_cvv",
        "private_key",
        "privatekey",
        "secret_key",
    }
)

#: Human labels for sensitive keys (``password_hash`` → ``password hash``).
_SENSITIVE_LABELS: Final[dict[str, str]] = {
    "password": "password",
    "passwd": "password",
    "pwd": "password",
    "password_hash": "password hash",
    "passwordhash": "password hash",
    "pwhash": "password hash",
    "hashed_password": "password hash",
    "ssn": "social security number",
    "social_security_number": "social security number",
    "socialsecuritynumber": "social security number",
    "credit_card": "credit card number",
    "creditcard": "credit card number",
    "card_number": "credit card number",
    "cardnumber": "credit card number",
    "ccnumber": "credit card number",
    "cc_number": "credit card number",
    "cvv": "card verification value",
    "cvc": "card verification value",
    "card_cvv": "card verification value",
    "private_key": "private key",
    "privatekey": "private key",
    "secret_key": "secret key",
}


def sensitive_label(key: str) -> str:
    """Human label for a sensitive field name (normalized)."""
    norm = re.sub(r"[\s_\-.]", "", key).lower()
    for raw, label in _SENSITIVE_LABELS.items():
        if re.sub(r"[\s_\-.]", "", raw).lower() == norm:
            return label
    return key


def is_sensitive_field(key: str) -> bool:
    """Whether ``key`` names sensitive data (normalization-insensitive)."""
    norm = re.sub(r"[\s_\-.]", "", str(key)).lower()
    return any(re.sub(r"[\s_\-.]", "", n).lower() == norm for n in SENSITIVE_FIELD_NAMES)


#: ``Server``/``X-Powered-By`` banner carrying a version number.
SERVER_BANNER_RE: Final[re.Pattern[str]] = re.compile(r"[A-Za-z][\w .+-]*?/\d+[\w.\-]*")


# --------------------------------------------------------------------- helpers


def _collect(
    text: str,
    patterns: tuple[tuple[str, re.Pattern[str]], ...],
    *,
    multiline: bool = False,
) -> list[SignatureHit]:
    if not text:
        return []
    out: list[SignatureHit] = []
    seen: set[str] = set()
    for label, pattern in patterns:
        match = pattern.search(text)
        if match is None:
            continue
        if label in seen:
            continue
        seen.add(label)
        out.append(SignatureHit(label=label, matched=match.group(0)[:200]))
    return out


__all__ = [
    "SENSITIVE_FIELD_NAMES",
    "SERVER_BANNER_RE",
    "SecretHit",
    "SignatureHit",
    "find_file_signatures",
    "find_nosql_errors",
    "find_secrets",
    "find_sql_errors",
    "find_stack_traces",
    "is_sensitive_field",
    "redact_secret",
    "sensitive_label",
]
