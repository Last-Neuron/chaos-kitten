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
* :func:`find_sql_syntax_errors` – the parser-level subset (syntax errors,
  unterminated quotes, unknown columns) that proves SQL injection; constraint
  and type errors raised by bound parameters never match.
* :func:`find_nosql_query_errors` – NoSQL query-parser errors (operator
  injection evidence), excluding duplicate-key / cast errors.
* :func:`find_stack_traces` – language stack-trace / verbose-error signatures.
* :func:`find_file_signatures` – contents of well-known files proving a file
  read (``/etc/passwd``, ``win.ini``, ``boot.ini``, PHP source, …).
* :func:`find_nosql_errors` – NoSQL (MongoDB-style) driver error signatures.
* :func:`find_secrets` – credential patterns (AWS, GCP, Stripe, GitHub, Slack,
  Google, generic private keys, JWTs) for the passive secrets detector.
* :data:`SENSITIVE_FIELD_NAMES` – JSON keys whose presence in a response body
  is a sensitive-data exposure (password, SSN, card number, …).
* :data:`SERVER_BANNER_RE` – ``Server``/``X-Powered-By`` version banners.

Performance contract: every matcher here is linear-time (or bounded) on
arbitrary input — repeats are bounded, classes that could repeat back-to-back
are guarded by lookbehinds, and signatures with a long variable head are
evaluated around a rare anchor (:class:`AnchoredPattern`). ``tests/detection``
times each one on hostile multi-megabyte inputs.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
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

#: The database-error matchers scan at most this many characters from the head
#: of a response plus :data:`_DB_SCAN_TAIL` from its tail. Error pages put the
#: message first (framework debug pages sometimes append it), and the bound
#: keeps every matcher linear and fast on hostile multi-megabyte bodies.
_DB_SCAN_HEAD: Final = 256 * 1024
_DB_SCAN_TAIL: Final = 64 * 1024


def _db_scan_window(text: str) -> str:
    """The part of ``text`` the SQL/NoSQL matchers look at (head + tail, bounded)."""
    if len(text) <= _DB_SCAN_HEAD + _DB_SCAN_TAIL:
        return text
    return text[:_DB_SCAN_HEAD] + "\n" + text[-_DB_SCAN_TAIL:]


#: Database error signatures, grouped by engine. Chosen to be specific enough
#: that they do not occur in ordinary API responses (the generic bucket is the
#: broadest and is therefore the weakest signal). These identify *that a
#: database error leaked* — including constraint and type errors that bound
#: parameters raise (``IntegrityError``, ``SQLSTATE[23000]``, ``ORA-00001``) —
#: so they are **not** proof of SQL injection on their own; the SQL injection
#: oracle uses :func:`find_sql_syntax_errors`.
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

#: Parser-level SQL errors: the statement text itself could not be parsed, or
#: names an identifier that does not exist. Bound parameters can never cause
#: these (a parameter is a value, never SQL text), unlike constraint violations
#: (``UNIQUE constraint failed``, ``Duplicate entry``, ``violates``) and type
#: errors (``Incorrect integer value``, ``invalid input syntax for type``,
#: ``ORA-01722``, ``datatype mismatch``), which are deliberately absent. Every
#: quantifier is bounded so matching stays linear on hostile input.
_SQL_SYNTAX_PATTERNS: Final[dict[str, list[str]]] = {
    "MySQL": [
        r"you have an error in your SQL syntax",
        r"check the manual that (?:corresponds to|fits) your (?:MySQL|MariaDB) server version",
        r"MySQLSyntaxErrorException",
        r"Unknown column '[^'\n]{1,64}' in '(?:field list|where clause|order clause|having clause|on clause)'",
        r"supplied argument is not a valid MySQL result",
        r"mysql_(?:fetch_array|fetch_assoc|fetch_row|num_rows|result)\(\) expects parameter 1 to be resource",
    ],
    "PostgreSQL": [
        r"unterminated quoted (?:string|identifier) at or near",
        r"syntax error at or near",
        r"syntax error at end of input",
        r"PG::(?:SyntaxError|UndefinedColumn)",
        r"column \"[^\"\n]{1,64}\" does not exist",
    ],
    "Microsoft SQL Server": [
        r"Unclosed quotation mark (?:after|before) the character string",
        r"Incorrect syntax near",
        r"Invalid column name '[^'\n]{1,64}'",
    ],
    "Oracle": [
        r"\bORA-(?:00900|00904|00907|00911|00917|00920|00921|00923|00933|00936|01740|01756)\b",
        r"quoted string not properly terminated",
        r"SQL command not properly ended",
    ],
    "SQLite": [
        r"\bnear \"[^\n]{0,40}?\": syntax error",
        r"unrecognized token: ",
        r"no such column: ",
    ],
    "generic SQL": [
        r"SQLSTATE\[42[0-9A-Z]{3}\]",
        r"org\.hibernate\.exception\.SQLGrammarException",
        r"org\.hibernate\.[\w.]{0,60}QuerySyntaxException",
        r"\bBadSqlGrammarException\b",
        r"Dynamic SQL Error[^\n]{0,80}?Token unknown",
        r"\bSQLCODE[=:]? ?-104\b",
    ],
}
_SQL_SYNTAX = _compile(_SQL_SYNTAX_PATTERNS)


def find_sql_errors(text: str) -> list[SignatureHit]:
    """Return the database-error signatures present in ``text`` (deduped by label).

    Identifies leaked database errors of any kind (including constraint and
    type errors). Not proof of injection — see :func:`find_sql_syntax_errors`.
    """
    return _collect(_db_scan_window(text), _SQL_ERRORS)


def find_sql_syntax_errors(text: str) -> list[SignatureHit]:
    """Return the parser-level SQL error signatures present in ``text``.

    These — and only these — show that input became part of SQL *text*: a
    syntax error, an unterminated quote, or an unknown column/identifier.
    Constraint violations and type-conversion errors, which bound parameters
    raise too, never match.
    """
    return _collect(_db_scan_window(text), _SQL_SYNTAX)


# --------------------------------------------------------------------- NoSQL

#: NoSQL driver error signatures (engine identification). Like
#: :data:`_SQL_ERROR_PATTERNS` they include errors that safe code raises too
#: (``E11000 duplicate key``, ``CastError``), so they are not injection proof.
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

#: Query-parser errors: an operator object reached the query engine and was
#: interpreted as an operator. Duplicate-key and cast/validation errors, which a
#: schema-validating (safe) handler raises for any odd value, are excluded.
_NOSQL_QUERY_PATTERNS: Final[dict[str, list[str]]] = {
    "MongoDB": [
        r"unknown (?:top level )?operator: ?\$\w{1,24}",
        r"\$(?:where|regex|ne|gt|gte|lt|lte|in|nin|expr|elemMatch) is not allowed",
        r"can't canonicalize query",
        r"\$(?:regex|options) has to be a string",
        r"\$(?:in|nin|all) needs an array",
        r"\$(?:in|nin) requires an array",
    ],
    "CouchDB": [r"\{\"error\":\"query_parse_error\""],
}
_NOSQL_QUERY = _compile(_NOSQL_QUERY_PATTERNS)


def find_nosql_errors(text: str) -> list[SignatureHit]:
    """Return the NoSQL driver error signatures present in ``text``."""
    return _collect(_db_scan_window(text), _NOSQL_ERRORS)


def find_nosql_query_errors(text: str) -> list[SignatureHit]:
    """Return NoSQL query-parser errors (operator objects reaching the query engine)."""
    return _collect(_db_scan_window(text), _NOSQL_QUERY)


# --------------------------------------------------------------- stack traces

#: How many anchor occurrences an :class:`AnchoredPattern` validates at most.
_MAX_ANCHORS: Final = 24


class AnchoredPattern:
    """A signature validated only in bounded windows around a cheap anchor.

    Some signatures (stack-trace frames) have a variable-length head and a
    rare, fixed tail (``:line 42``, ``.php on line``, ``:12:7)``). Searching
    for the whole pattern lets every start position rescan a long run of
    attacker-controlled text — super-linear backtracking that a hostile 2 MiB
    response turns into a scan-freezing hang. Instead, ``anchor`` (a
    linear-time pattern for the mandatory tail) is scanned once, and ``full``
    is evaluated only in ``[anchor.start - before, anchor.end + after]`` for at
    most ``max_anchors`` anchors: O(len(text)) plus a constant, whatever the
    input. Exposes ``search`` like :class:`re.Pattern`.
    """

    __slots__ = ("after", "anchor", "before", "full", "max_anchors")

    def __init__(
        self,
        anchor: str,
        full: str,
        *,
        before: int,
        after: int = 0,
        flags: int = 0,
        max_anchors: int = _MAX_ANCHORS,
    ) -> None:
        self.anchor = re.compile(anchor, flags)
        self.full = re.compile(full, flags)
        self.before = before
        self.after = after
        self.max_anchors = max_anchors

    @property
    def pattern(self) -> str:
        return self.full.pattern

    @property
    def groups(self) -> int:
        return self.full.groups

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        """Non-overlapping matches of ``full``, found around the first anchors."""
        last_end = -1
        for count, anchor in enumerate(self.anchor.finditer(text)):
            if count >= self.max_anchors:
                return
            start = max(0, anchor.start() - self.before, last_end)
            match = self.full.search(text, start, anchor.end() + self.after)
            if match is not None:
                last_end = match.end()
                yield match

    def search(self, text: str) -> re.Match[str] | None:
        return next(self.finditer(text), None)


#: Anything with ``search(text) -> Match | None`` (a compiled regex or an anchored one).
Searcher = re.Pattern[str] | AnchoredPattern

# Frame signatures with a long, variable head: validated around their tail.
# Every quantifier is bounded and no repeated class can span a newline, so the
# work per window is bounded too.
NODE_FRAME: Final = AnchoredPattern(
    r":\d{1,7}:\d{1,7}\)",
    r"(?:^|\n|\\n)[ \t]{1,40}at [^\n()]{1,300}\([^()\n]{1,400}:\d{1,7}:\d{1,7}\)",
    before=760,
    flags=re.MULTILINE,
)
DOTNET_FRAME: Final = AnchoredPattern(
    r":line \d{1,7}",
    r"\bat [\w.<>`\[\],]{1,300}\([^()\n]{0,300}\) in [^\n]{1,300}?:line \d{1,7}",
    before=920,
)
PHP_ERROR: Final = AnchoredPattern(
    r"\.php(?:</b>)? on line",
    r"(?:Fatal error|Parse error|Warning)(?:</b>)?:[^\n]{1,300}?\.php(?:</b>)? on line (?:<b>)?\d{1,7}",
    before=340,
    after=16,
)
_PHP_MESSAGE: Final = AnchoredPattern(
    PHP_ERROR.anchor.pattern,
    r"(?:Fatal error|Parse error|Warning|Notice)(?:</b>)?:[^\n]{1,300}?\.php(?:</b>)? on line (?:<b>)?\d{1,7}",
    before=340,
    after=16,
)
_RAILS_PATH: Final = AnchoredPattern(
    r"\.rb:\d",
    r"app/(?:controllers|models|views)/[\w/]{1,200}\.rb:\d{1,7}",
    before=230,
    after=8,
)

_STACK_TRACE_PATTERNS: Final[dict[str, list[str]]] = {
    "Python": [
        r"Traceback \(most recent call last\):",
        r"File \\?\"[^\"\n]{1,400}\", line \d{1,7}, in ",
        r"\b\w{1,80}Error: [^\n]{1,200}",
    ],
    "Java": [
        r"\bat [\w.$]{1,300}\([\w.$]{1,200}\.java:\d{1,7}\)",
        r"Exception in thread \"",
        r"\bjava\.lang\.\w{1,100}(?:Exception|Error)\b",
        r"\bcaused by: [\w.$]{1,300}(?:Exception|Error)",
    ],
    "PHP": [
        r"Stack trace:(?:\s|\\n){0,20}#0 ",
        r"<b>(?:Fatal error|Warning|Notice)</b>",
    ],
    "Node.js": [
        r"\b(?:ReferenceError|TypeError|RangeError|SyntaxError): [^\n]{1,200}",
        r"\bat process\._tickCallback",
    ],
    "Ruby": [
        r"\.rb:\d{1,7}:in `",
        r"\b(?:NoMethodError|RuntimeError|ActiveRecord::\w{1,80})\b",
    ],
    ".NET": [
        r"\bSystem\.\w{1,100}(?:Exception)\b",
        r"Microsoft\.AspNetCore\.Diagnostics",
    ],
    "Go": [
        r"\bgoroutine \d{1,7} \[",
        r"^panic: ",
    ],
    "Rails": [
        r"ActionController::\w{1,80}",
    ],
}
_STACK_TRACES: Final[tuple[tuple[str, Searcher], ...]] = (
    *_compile(_STACK_TRACE_PATTERNS),
    ("PHP", _PHP_MESSAGE),
    ("Node.js", NODE_FRAME),
    (".NET", DOTNET_FRAME),
    ("Rails", _RAILS_PATH),
)


#: Stack-trace and file-content matchers scan at most this many characters
#: from the head of a response plus ``_TRACE_SCAN_TAIL`` from its tail: traces
#: and disclosed files sit at the start (or, on some debug pages, the end) of
#: a body, and the bound keeps a hostile 2 MiB response cheap for the ~30
#: matchers that run on every fuzz response.
_TRACE_SCAN_HEAD: Final = 256 * 1024
_TRACE_SCAN_TAIL: Final = 64 * 1024


def _trace_scan_window(text: str) -> str:
    """The part of ``text`` the stack-trace / file matchers look at (head + tail)."""
    if len(text) <= _TRACE_SCAN_HEAD + _TRACE_SCAN_TAIL:
        return text
    return text[:_TRACE_SCAN_HEAD] + "\n" + text[-_TRACE_SCAN_TAIL:]


def find_stack_traces(text: str) -> list[SignatureHit]:
    """Return the stack-trace / verbose-error signatures present in ``text``.

    The generic ``\\w+Error`` style patterns are intentionally secondary; a
    detector must still confirm the signature is absent from the baseline.
    Linear-time on any input (bounded quantifiers / anchored frame matchers)
    and bounded to the head and tail of very large bodies.
    """
    return _collect(_trace_scan_window(text), _STACK_TRACES, multiline=True)


# -------------------------------------------------------------- file contents

_FILE_PATTERNS: Final[dict[str, list[str]]] = {
    "/etc/passwd": [r"root:.{0,20}?:0:0:", r"daemon:.{0,20}?:1:1:"],
    "/etc/shadow": [r"root:[!*$][^:\n]{0,200}:\d{1,7}:"],
    "/etc/group": [r"root:x:0:(?:\s|$)"],
    "/etc/hosts": [r"127\.0\.0\.1[ \t]{1,20}localhost"],
    "Windows win.ini": [r"\[fonts\]", r"\[extensions\]", r"for 16-bit app support"],
    "Windows boot.ini": [r"\[boot loader\]", r"\[operating systems\]"],
    "Windows SAM/registry": [r"\[HKEY_LOCAL_MACHINE"],
    "PHP source": [r"<\?php\b"],
    "SSH private key": [r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"],
}
_FILE_SIGNATURES = _compile(_FILE_PATTERNS)


def find_file_signatures(text: str) -> list[SignatureHit]:
    """Return signatures of well-known file contents present in ``text``.

    Bounded to the head and tail of very large bodies (see
    :func:`find_stack_traces`).
    """
    return _collect(_trace_scan_window(text), _FILE_SIGNATURES, multiline=True)


# ------------------------------------------------------------------- secrets


class SecretHit(NamedTuple):
    """A detected secret: its human type, the matched span and a redacted view.

    ``start`` is the offset of the first occurrence of ``matched`` in the
    scanned text (``-1`` when unknown), so callers can judge its context.
    """

    kind: str
    matched: str
    redacted: str
    start: int = -1


#: Kind label of JWT hits (callers treat issued session tokens specially).
JWT_KIND: Final = "JSON Web Token"

#: At most this many distinct secrets are reported per text (bounds the work
#: done on, and the evidence produced for, hostile responses).
_MAX_SECRET_HITS: Final = 50

# (kind, pattern, context): a hit counts only if ``context`` (when set) is also
# present in the text. Each pattern is linear-time on hostile input: a match
# can only start at the beginning of a token (a lookbehind guard) and every
# repeat is bounded. Patterns start with their literal prefix and check the
# token boundary *after* it (``eyJ(?<![…]eyJ)`` ≡ ``(?<![…])eyJ``), so the
# regex engine's literal-prefix search skips ordinary text at C speed.
_SECRET_PATTERNS: Final[tuple[tuple[str, Searcher, re.Pattern[str] | None], ...]] = (
    (
        "AWS Access Key ID",
        re.compile(
            r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|ASCA)(?<!\w....)[0-9A-Z]{16}\b"
        ),
        None,
    ),
    # ``aws_secret_access_key = "<40 chars>"``: validated around the assigned
    # 40-character value (the rare part), not from every "aws" in the text.
    (
        "AWS Secret Access Key",
        AnchoredPattern(
            r"(?:=>|[:=])[ \t]{0,3}['\"]?[0-9a-zA-Z/+]{40}(?![0-9a-zA-Z/+=])",
            r"(?<![a-z0-9])aws[\w.\-]{0,24}?(?:secret|private)[\w.\-]{0,24}['\"]?"
            r"[ \t]{0,3}(?:=>|[:=])[ \t]{0,3}['\"]?([0-9a-zA-Z/+]{40})(?![0-9a-zA-Z/+=])",
            before=64,
            flags=re.IGNORECASE,
            max_anchors=512,
        ),
        None,
    ),
    ("GCP API Key", re.compile(r"AIza(?<!\wAIza)[0-9A-Za-z_\-]{35}\b"), None),
    # A service-account *key file*: the key id next to "type": "service_account"
    # (a principal listing that merely says "service_account" is not a secret;
    # the private key itself is reported as "Private Key").
    (
        "GCP Service Account Key",
        re.compile(r"\"private_key_id\"\s{0,5}:\s{0,5}\"([0-9a-f]{40})\""),
        re.compile(r"\"type\"\s{0,5}:\s{0,5}\"service_account\""),
    ),
    (
        "Stripe Secret Key",
        re.compile(r"[rs]k_(?<!\w[rs]k_)(?:live|test)_[0-9a-zA-Z]{10,247}\b"),
        None,
    ),
    ("GitHub Token", re.compile(r"gh[pousr]_(?<!\w....)[0-9A-Za-z]{30,255}\b"), None),
    (
        "GitHub Fine-grained Token",
        re.compile(r"github_pat_(?<!\wgithub_pat_)[0-9A-Za-z_]{40,255}\b"),
        None,
    ),
    (
        "Slack Token",
        re.compile(r"xox(?<![0-9A-Za-z-]xox)[baprs]-[0-9A-Za-z-]{10,255}"),
        None,
    ),
    (
        "Slack Webhook",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,255}"),
        None,
    ),
    (
        "Google OAuth Token",
        re.compile(r"ya29\.(?<![0-9A-Za-z_-]ya29\.)[0-9A-Za-z_\-]{20,2048}"),
        None,
    ),
    # The whole PEM block when present, so redacting the hit removes the key material.
    (
        "Private Key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
            r"[^-]{0,16384}(?:-----END [A-Z ]{0,24}PRIVATE KEY(?: BLOCK)?-----)?"
        ),
        None,
    ),
    (
        JWT_KIND,
        re.compile(
            r"eyJ(?<![A-Za-z0-9_-]eyJ)[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{8,16384}"
            r"\.[A-Za-z0-9_-]{8,2048}(?![A-Za-z0-9_-])"
        ),
        None,
    ),
    ("Twilio API Key", re.compile(r"SK(?<!\wSK)[0-9a-fA-F]{32}\b"), None),
    (
        "SendGrid API Key",
        re.compile(r"SG\.(?<!\wSG\.)[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b"),
        None,
    ),
)


#: Literal substrings a text must contain for a secret pattern to be run (a
#: C-speed ``in`` test that skips most of the ~15 regex passes on ordinary
#: bodies). ``(literals, ignore_case)``; kinds not listed always run.
_SECRET_LITERALS: Final[dict[str, tuple[tuple[str, ...], bool]]] = {
    "AWS Access Key ID": (
        ("AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "ASCA"),
        False,
    ),
    "AWS Secret Access Key": (("aws",), True),
    "GCP API Key": (("AIza",), False),
    "GCP Service Account Key": (('"private_key_id"',), False),
    "Stripe Secret Key": (("k_live_", "k_test_"), False),
    "GitHub Token": (("ghp_", "gho_", "ghu_", "ghs_", "ghr_"), False),
    "GitHub Fine-grained Token": (("github_pat_",), False),
    "Slack Token": (("xox",), False),
    "Slack Webhook": (("hooks.slack.com",), False),
    "Google OAuth Token": (("ya29.",), False),
    "Private Key": (("PRIVATE KEY",), False),
    JWT_KIND: (("eyJ",), False),
    "Twilio API Key": (("SK",), False),
    "SendGrid API Key": (("SG.",), False),
}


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
    """Return the credentials/secret patterns present in ``text`` (redacted).

    Linear-time on any input; at most ``_MAX_SECRET_HITS`` distinct hits.
    """
    seen: set[tuple[str, str]] = set()
    out: list[SecretHit] = []
    if not text:
        return out
    lowered: str | None = None
    for kind, pattern, context in _SECRET_PATTERNS:
        literals = _SECRET_LITERALS.get(kind)
        if literals is not None:
            needles, ignore_case = literals
            if ignore_case:
                if lowered is None:
                    lowered = text.lower()
                haystack = lowered
            else:
                haystack = text
            if not any(needle in haystack for needle in needles):
                continue
        if context is not None and context.search(text) is None:
            continue
        for match in pattern.finditer(text):
            group = 1 if (pattern.groups and match.group(1)) else 0
            raw = match.group(group)
            key = (kind, raw)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                SecretHit(
                    kind=kind,
                    matched=raw,
                    redacted=redact_secret(raw),
                    start=match.start(group),
                )
            )
            if len(out) >= _MAX_SECRET_HITS:
                return out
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
    return any(
        re.sub(r"[\s_\-.]", "", n).lower() == norm for n in SENSITIVE_FIELD_NAMES
    )


#: ``Server``/``X-Powered-By`` banner carrying a version number
#: (``nginx/1.25.3``, ``Werkzeug/3.0.1 Python/3.12``). A match can only start at
#: the beginning of a product token and every repeat is bounded, so it is
#: linear-time even on a hostile 100 KiB header value.
SERVER_BANNER_RE: Final[re.Pattern[str]] = re.compile(
    r"(?<![\w.+-])[A-Za-z][\w.+-]{0,63}/\d{1,8}[\w.\-]{0,32}"
)

#: Longest header value the banner matcher looks at.
MAX_BANNER_CHARS: Final = 1024


# --------------------------------------------------------------------- helpers


def _collect(
    text: str,
    patterns: Sequence[tuple[str, Searcher]],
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
    "DOTNET_FRAME",
    "JWT_KIND",
    "MAX_BANNER_CHARS",
    "NODE_FRAME",
    "PHP_ERROR",
    "SENSITIVE_FIELD_NAMES",
    "SERVER_BANNER_RE",
    "AnchoredPattern",
    "SecretHit",
    "Searcher",
    "SignatureHit",
    "find_file_signatures",
    "find_nosql_errors",
    "find_nosql_query_errors",
    "find_secrets",
    "find_sql_errors",
    "find_sql_syntax_errors",
    "find_stack_traces",
    "is_sensitive_field",
    "redact_secret",
    "sensitive_label",
]
