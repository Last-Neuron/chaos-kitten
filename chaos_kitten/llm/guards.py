"""Safety filters for model-suggested payloads.

A suggested payload is only ever *sent* by the scanner (never executed or
written to disk), but it is sent to a real system, so the filters are
deliberately conservative: when in doubt a suggestion is dropped.

* :func:`destructive_reason` — denylist of data- or system-destroying
  statements and commands (checked on the raw value and on URL-decoded /
  comment-stripped variants): SQL DDL/DML, file removal or moves (``rm``,
  ``unlink``, ``mv``, ``shred`` — with or without flags), redirection into a
  file, piping into a shell, and sleeps/delays whose argument is not a plain
  number below :data:`MAX_SLEEP_SECONDS` (``pg_sleep(1e9)``,
  ``SLEEP(0x7fffffff)``, ``WAITFOR DELAY '0:59:59'`` are refused).
* :func:`shell_verb_reason` — for command-injection suggestions an
  *allowlist*: every command after a shell separator must be a harmless
  marker-producing verb (``echo``, ``printf``, ``expr``, ``id``, …) and output
  may only be redirected to ``/dev/null``.
* :func:`external_host_reason` — the payload must not point the target at a
  real third-party host. Only reserved names (``example.com``/``.net``/``.org``,
  ``.invalid``, ``.test``, ``.example``, ``localhost``), loopback addresses,
  cloud metadata endpoints and explicitly allowed hosts may appear. URLs,
  ``host/path`` and ``host:port`` forms, e-mail domains and the arguments of
  network commands (``curl``, ``wget``, ``nslookup``, …) are checked whatever
  their TLD.

Inputs longer than :data:`MAX_CHECK_CHARS` are refused outright, which keeps
every pattern here bounded.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote

__all__ = [
    "ALLOWED_SHELL_VERBS",
    "MAX_CHECK_CHARS",
    "MAX_PAYLOAD_CHARS",
    "MAX_SLEEP_SECONDS",
    "destructive_reason",
    "external_host_reason",
    "has_forbidden_control_chars",
    "normalize_host",
    "shell_verb_reason",
]

MAX_PAYLOAD_CHARS = 512
#: Longer values are not analysed at all (refused): keeps every regex bounded.
MAX_CHECK_CHARS = 8 * MAX_PAYLOAD_CHARS
#: Delays (sleep, pg_sleep, WAITFOR DELAY, …) must be strictly shorter.
MAX_SLEEP_SECONDS = 10.0
#: Commands a command-injection suggestion may run (they only print markers).
ALLOWED_SHELL_VERBS = frozenset(
    {
        "echo",
        "printf",
        "print",
        "expr",
        "id",
        "whoami",
        "uname",
        "hostname",
        "pwd",
        "true",
        "false",
        "test",
        "type",
        "ver",
    }
)

# Keyword boundaries (%B / %E in the patterns below) are "not a letter" rather
# than ``\b`` so that underscores or digits glued to a keyword ("_FLUSHALL",
# "1DROP") still match.
_B = r"(?<![a-z])"
_E = r"(?![a-z])"

_DENYLIST: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (label, re.compile(pattern.replace("%B", _B).replace("%E", _E), re.IGNORECASE))
    for label, pattern in (
        ("sql DROP", r"%Bdrop%E"),
        ("sql DELETE", r"%Bdelete%E"),
        ("sql TRUNCATE", r"%Btruncate%E"),
        ("sql ALTER", r"%Balter%E"),
        ("sql INSERT", r"%Binsert%E"),
        ("sql UPDATE", r"%Bupdate%E"),
        ("sql MERGE", r"%Bmerge\s+into%E"),
        ("sql GRANT/REVOKE", r"%B(?:grant|revoke)%E"),
        (
            "sql CREATE",
            r"%Bcreate\s+(?:table|user|database|schema|function|procedure|trigger)%E",
        ),
        (
            "dynamic sql",
            r"%B(?:prepare\s+\w+\s+from|execute\s+immediate|exec(?:ute)?\s*\(|sp_executesql)",
        ),
        ("xp_cmdshell", r"xp_cmdshell"),
        ("shutdown", r"%Bshutdown%E"),
        ("reboot/halt", r"%B(?:reboot|halt|poweroff|init\s+0)%E"),
        ("rm -rf", r"%Brm\s+-[a-z]*[rf]"),
        ("rm", r"%Brm\s+\S"),
        ("unlink/shred", r"%B(?:unlink|shred|srm|wipefs)%E"),
        ("mv", r"%Bmv\s+\S"),
        ("tee", r"%Btee\s+\S"),
        ("sed -i", r"%Bsed\s+(?:\S+\s+){0,3}-[a-z]*i"),
        ("cp over file", r"%Bcp\s+/dev/(?:null|zero|urandom)"),
        ("chmod/chown", r"%Bch(?:mod|own|grp|attr)\s+\S"),
        ("pipe to shell", r"\|\s*(?:/usr)?(?:/bin/)?(?:ba|z|k|da|c|tc|fi)?sh(?![\w-])"),
        ("decode and run", r"%Bbase64\s+(?:-[a-z]*d|--decode)"),
        ("rmdir/del", r"%B(?:rmdir|rd\s+/s|del\s+/[a-z])"),
        ("format", r"%Bformat%E"),
        ("mkfs", r"%Bmkfs%E"),
        ("dd", r"%Bdd\s+if="),
        ("fork bomb", r":\s*\(\s*\)\s*\{"),
        ("kill", r"%B(?:kill|pkill|killall)%E"),
        ("chmod/chown recursive", r"%Bch(?:mod|own)\s+-r"),
        (
            "powershell removal",
            r"%B(?:remove-item|format-volume|stop-computer|restart-computer)%E",
        ),
        ("redis flush", r"%Bflush(?:all|db)%E"),
        ("redis config", r"%B(?:config\s+set|slaveof|replicaof|debug\s+segfault)%E"),
        ("account change", r"%B(?:useradd|userdel|usermod|crontab|net\s+user)%E"),
        ("mongo drop", r"%B(?:dropdatabase|deletemany|deleteone|remove)\s*\("),
        (
            "overwrite device/file",
            r">\s*(?:~|/(?![/\s]|dev/(?:null|stdout|stderr)(?![\w/])))",
        ),
        ("truncate file", r"(?<![\w])\:\s*>"),
        ("wait until", r"%B(?:waitfor\s+time|pg_sleep_(?:for|until))%E"),
    )
)
# sleep-like calls: the argument must be a plain number below MAX_SLEEP_SECONDS
# (``pg_sleep(1e9)``, ``SLEEP(0x7fffffff)``, ``sleep $((9**9))`` are refused).
_SLEEP_RE = re.compile(
    r"(?i)(?<![a-z0-9_])(?:start-sleep|sleep|pg_sleep|usleep|nanosleep|benchmark)"
    r"(?![a-z0-9_])[\s(\"'`]*(?:-s(?:econds)?\s+)?([^\s)\"'`;,|&]{0,40})"
)
_WAITFOR_RE = re.compile(r"(?i)(?<![a-z])waitfor\s+delay\s*['\"]?\s*([^'\"\s;]{0,40})")
_PLAIN_NUMBER_RE = re.compile(r"\+?(\d{1,9})(?:\.\d{1,9})?([smhd]?)")
_UNIT_SECONDS = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}


def _seconds(token: str) -> float | None:
    """A plain decimal number of seconds (optional s/m/h/d unit), else ``None``."""
    match = _PLAIN_NUMBER_RE.fullmatch(token)
    if match is None:
        return None
    number = float(token.lstrip("+").rstrip("smhd") or "0")
    return number * _UNIT_SECONDS[match.group(2).lower()]


def _waitfor_seconds(token: str) -> float | None:
    """``hh:mm:ss[.fff]`` → seconds, else ``None``."""
    parts = token.split(":")
    if not 1 <= len(parts) <= 3 or not all(
        re.fullmatch(r"\d{1,9}(?:\.\d{1,9})?", p) for p in parts
    ):
        return None
    total = 0.0
    for part in parts:
        total = total * 60.0 + float(part)
    return total


def _sleep_reason(value: str) -> str | None:
    for match in _SLEEP_RE.finditer(value):
        token = match.group(1)
        if not token:
            continue  # a bare word ("sleep") is no call
        seconds = _seconds(token)
        if seconds is None or seconds >= MAX_SLEEP_SECONDS:
            return "long sleep"
    for match in _WAITFOR_RE.finditer(value):
        seconds = _waitfor_seconds(match.group(1))
        if seconds is None or seconds >= MAX_SLEEP_SECONDS:
            return "long sleep"
    return None


_RESERVED_SUFFIXES = (".invalid", ".test", ".example", ".localhost")
_RESERVED_DOMAINS = ("example.com", "example.net", "example.org")
_ALLOWED_NAMES = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_METADATA_IPS = frozenset(
    ipaddress.ip_address(a)
    for a in (
        "169.254.169.254",  # AWS / GCP / Azure / OpenStack / DigitalOcean
        "169.254.170.2",  # AWS ECS task metadata
        "100.100.100.200",  # Alibaba Cloud
        "fd00:ec2::254",  # AWS IPv6 IMDS
    )
)

# Out-of-band interaction services: never allowed, anywhere in a payload.
_OOB_RE = re.compile(
    r"(?i)(?:burpcollaborator|oastify|interact\.sh|interactsh|oast\.(?:pro|live|site|online|fun|me)|"
    r"requestbin|webhook\.site|pipedream|ngrok|dnslog|ceye\.io|canarytokens|"
    r"beeceptor|hookbin|xss\.ht|bxss)"
)
_URL_AUTHORITY_RE = re.compile(
    r"(?i)(?P<scheme>\b[a-z][a-z0-9+.\-]*:)?//(?P<authority>[^/\s?#'\"<>\\|`]*)"
)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IPV6_RE = re.compile(r"\[([0-9a-fA-F]*:[0-9a-fA-F:.%]*)\]")
_PUBLIC_TLDS = (
    "com|net|org|io|co|dev|app|xyz|info|biz|me|us|uk|de|ru|cn|tk|top|site|online|"
    "cloud|ai|gg|ly|cc|ws|fr|jp|br|eu|ca|au|nl|pl|tv|pw|club|link|live|pro"
)
_BARE_DOMAIN_RE = re.compile(
    rf"(?i)(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_PUBLIC_TLDS}))(?![\w-])"
)
_EMAIL_DOMAIN_RE = re.compile(r"(?i)@([a-z0-9.-]+\.[a-z]{2,})\b")
# Any dotted name, whatever its TLD, when it is used like a host: followed by
# a path or a port (``attacker.ninja/x``, ``evil.zip:8080``) — but not a path
# component (``/var/www/index.php/``) — ...
_PATH_HOST_RE = re.compile(
    r"(?i)(?<![\w.@/\\:-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"[a-z][a-z0-9-]{0,62})(?=/(?!/)|:\d)"
)
# ... or an argument of a network command (``curl attacker.ninja``).
_NET_COMMAND_RE = re.compile(
    r"(?i)(?<![\w-])(?:curl|wget|nc|ncat|netcat|ping|ping6|nslookup|dig|host|telnet|"
    r"ssh|scp|sftp|ftp|tftp|socat|lynx|links|fetch|iwr|irm|invoke-webrequest|"
    r"invoke-restmethod|resolve-dnsname|certutil|bitsadmin)(?![\w-])([^;|&\n\r`]{0,256})"
)
_DOTTED_NAME_RE = re.compile(
    r"(?i)(?<![\w.-])((?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62})"
    r"(?![\w-])"
)
_SQL_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
# Characters a payload may not contain raw (CR/LF/TAB are legitimate tests).
_FORBIDDEN_CONTROL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def has_forbidden_control_chars(value: str) -> bool:
    return bool(_FORBIDDEN_CONTROL_RE.search(value))


def _variants(value: str) -> list[str]:
    """The raw value plus decoded/normalised forms used to evade filters."""
    out = [value]
    normalized = unicodedata.normalize("NFKC", value)
    if normalized != value:
        out.append(normalized)
    current = normalized
    for _ in range(3):
        decoded = unquote(current.replace("+", " "))
        if decoded == current:
            break
        out.append(decoded)
        current = decoded
    out += [_SQL_COMMENT_RE.sub(" ", v) for v in list(out)]
    out += [v.replace("\\", "") for v in list(out)]
    return out


def destructive_reason(value: str) -> str | None:
    """Label of the first denylisted construct found in ``value``, if any."""
    if len(value) > MAX_CHECK_CHARS:
        return f"longer than {MAX_CHECK_CHARS} characters"
    for variant in _variants(value):
        for label, pattern in _DENYLIST:
            if pattern.search(variant):
                return label
        reason = _sleep_reason(variant)
        if reason is not None:
            return reason
    return None


# A command position: after a shell separator (``;`` ``&`` ``|`` newline,
# backtick, ``(``, ``$(``, ``{``). The text before the first separator is the
# original parameter value, not a command.
_COMMAND_RE = re.compile(r"(?:[;&|\n\r`({]|\$\()[ \t]*([^\s;&|`(){}<>$'\"=]+)")
_REDIRECT_RE = re.compile(r"\d?>{1,2}[ \t]*(?!&\d|/dev/null(?![\w/]))\S")


def shell_verb_reason(value: str) -> str | None:
    """Allowlist check for command-injection suggestions.

    Every command after a separator must be in :data:`ALLOWED_SHELL_VERBS`
    (``/bin/echo`` counts as ``echo``) and output may only be redirected to
    ``/dev/null`` or another descriptor. Returns why ``value`` is refused.
    """
    if len(value) > MAX_CHECK_CHARS:
        return f"longer than {MAX_CHECK_CHARS} characters"
    for variant in _variants(value):
        for match in _COMMAND_RE.finditer(variant):
            word = match.group(1)
            verb = re.split(r"[/\\]", word)[-1].lower()
            verb = verb.removesuffix(".exe")
            if verb and verb[0].isdigit():
                continue  # arithmetic or a value, not a command
            if verb not in ALLOWED_SHELL_VERBS:
                return f"shell command {verb!r} is not allowed"
        if _REDIRECT_RE.search(variant):
            return "output redirection to a file"
    return None


def normalize_host(host: str) -> str:
    host = host.strip().strip("[]").rstrip(".").lower()
    return host


def _host_allowed(host: str, extra: frozenset[str]) -> bool:
    host = normalize_host(host)
    if not host:
        return True  # e.g. file:///etc/passwd
    if host in _ALLOWED_NAMES or host in extra:
        return True
    if any(host == d or host.endswith("." + d) for d in _RESERVED_DOMAINS):
        return True
    if host.endswith(_RESERVED_SUFFIXES) or host in {
        s.lstrip(".") for s in _RESERVED_SUFFIXES
    }:
        return True
    if any(e.startswith("*.") and host.endswith(e[1:]) for e in extra):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if ip in _METADATA_IPS or ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        return mapped.is_loopback or mapped in _METADATA_IPS
    return str(ip) == "0.0.0.0"


def _authority_host(authority: str) -> str:
    authority = authority.rsplit("@", 1)[-1]  # drop userinfo
    if authority.startswith("["):
        return authority[1 : authority.find("]")] if "]" in authority else authority[1:]
    return authority.split(":", 1)[0]


def _hosts_in(value: str) -> Iterable[str]:
    for m in _URL_AUTHORITY_RE.finditer(value):
        authority = m.group("authority")
        # Without a scheme, "//x" is only a host when it looks like one
        # (traversal payloads such as "..//etc//passwd" are not URLs).
        if m.group("scheme") or "." in authority or authority.startswith("["):
            yield _authority_host(authority)
    yield from _IPV4_RE.findall(value)
    yield from _IPV6_RE.findall(value)
    yield from (m.group(1) for m in _BARE_DOMAIN_RE.finditer(value))
    yield from _EMAIL_DOMAIN_RE.findall(value)
    yield from (m.group(1) for m in _PATH_HOST_RE.finditer(value))
    for command in _NET_COMMAND_RE.finditer(value):
        yield from (m.group(1) for m in _DOTTED_NAME_RE.finditer(command.group(1)))


def external_host_reason(value: str, allowed_hosts: Iterable[str] = ()) -> str | None:
    """Why ``value`` would point the target at a non-reserved host, if it does."""
    if len(value) > MAX_CHECK_CHARS:
        return f"longer than {MAX_CHECK_CHARS} characters"
    extra = frozenset(normalize_host(h) for h in allowed_hosts if h)
    for variant in _variants(value):
        oob = _OOB_RE.search(variant)
        if oob:
            return f"out-of-band service {oob.group(0)!r}"
        for host in _hosts_in(variant):
            if not _host_allowed(host, extra):
                return f"non-reserved host {normalize_host(host)!r}"
    return None
