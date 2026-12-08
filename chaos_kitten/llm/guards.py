"""Safety filters for model-suggested payloads.

A suggested payload is only ever *sent* by the scanner (never executed or
written to disk), but it is sent to a real system, so the filters are
deliberately conservative: when in doubt a suggestion is dropped.

* :func:`destructive_reason` — denylist of data- or system-destroying
  statements and commands (checked on the raw value and on URL-decoded /
  comment-stripped variants).
* :func:`external_host_reason` — the payload must not point the target at a
  real third-party host. Only reserved names (``example.com``/``.net``/``.org``,
  ``.invalid``, ``.test``, ``.example``, ``localhost``), loopback addresses,
  cloud metadata endpoints and explicitly allowed hosts may appear.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Iterable
from urllib.parse import unquote

__all__ = [
    "MAX_PAYLOAD_CHARS",
    "destructive_reason",
    "external_host_reason",
    "has_forbidden_control_chars",
    "normalize_host",
]

MAX_PAYLOAD_CHARS = 512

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
            r">\s*/(?:dev/(?!null)|etc/|bin/|boot/|lib|usr/|var/)",
        ),
        (
            "long sleep",
            r"%B(?:sleep|pg_sleep|waitfor\s+delay|benchmark)\s*\(?\s*'?\s*"
            r"(?:0*\d{3,}|0*[1-9]\d(?:\.\d+)?)(?!\d)",
        ),
    )
)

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
    for variant in _variants(value):
        for label, pattern in _DENYLIST:
            if pattern.search(variant):
                return label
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


def external_host_reason(value: str, allowed_hosts: Iterable[str] = ()) -> str | None:
    """Why ``value`` would point the target at a non-reserved host, if it does."""
    extra = frozenset(normalize_host(h) for h in allowed_hosts if h)
    for variant in _variants(value):
        oob = _OOB_RE.search(variant)
        if oob:
            return f"out-of-band service {oob.group(0)!r}"
        for host in _hosts_in(variant):
            if not _host_allowed(host, extra):
                return f"non-reserved host {normalize_host(host)!r}"
    return None
