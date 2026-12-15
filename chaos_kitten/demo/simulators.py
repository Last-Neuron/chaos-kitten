"""Harmless, deterministic stand-ins for the dangerous capabilities of the lab's MCP tools.

The Vulnerable Kitten Lab's MCP server (:mod:`chaos_kitten.demo.mcp_lab`) offers
tools that are vulnerable to path traversal, server-side request forgery and OS
command injection. None of them touches the machine running the lab:

* :func:`read_virtual_file` resolves paths against a small **in-memory** file
  system (:data:`FAKE_SYSTEM_FILES` and the tool's own documents). Host files
  are never opened.
* :func:`simulate_fetch` answers URLs from canned responses (including fake
  cloud-metadata services). It never opens a socket or resolves a name.
* :func:`simulate_shell` interprets a command line with a **toy POSIX shell**
  written in Python: separators (``;`` ``&&`` ``||`` ``|`` ``&`` newline),
  quoting, ``$VAR``, ``$(…)`` / backtick command substitution and ``$((…))``
  64-bit arithmetic, and a handful of fake commands (``ping``, ``echo``,
  ``printf``, ``id``, ``whoami``, ``uname``, ``hostname``, ``pwd``, ``cat``,
  ``ls``, ``true``, ``false``, ``sleep`` which never sleeps). Nothing is
  executed by the operating system.

Every function bounds its input (:data:`MAX_COMMAND_LENGTH`,
:data:`MAX_URL_LENGTH`, :data:`MAX_PATH_LENGTH`) before doing any work and
then runs in time linear in that bounded input, so hostile values cannot slow
the lab down. Nothing here imports Flask; the module is pure standard library.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final
from urllib.parse import urlsplit

__all__ = [
    "FAKE_DOCS_DIR",
    "FAKE_HOSTNAME",
    "FAKE_PASSWD",
    "FAKE_SYSTEM_FILES",
    "FAKE_USER",
    "FAKE_WORKDIR",
    "FAKE_WORKDIR_FILES",
    "MAX_COMMAND_LENGTH",
    "MAX_PATH_LENGTH",
    "MAX_URL_LENGTH",
    "FetchError",
    "FetchResult",
    "ShellResult",
    "read_virtual_file",
    "simulate_fetch",
    "simulate_shell",
]

# --------------------------------------------------------------------- fake host

#: The fake account the simulated shell runs as.
FAKE_USER: Final = "kitten"
#: The fake host name of the simulated machine.
FAKE_HOSTNAME: Final = "kitten-lab"

#: A harmless, synthetic ``/etc/passwd`` (no real accounts, no hashes).
FAKE_PASSWD: Final = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "kitten:x:1000:1000:Vulnerable Kitten Lab:/home/kitten:/bin/sh\n"
)

#: Synthetic system files, keyed by normalised, lower-cased absolute path.
#: Nothing secret-shaped lives here: ``~/.ssh/id_rsa`` (which the poisoned MCP
#: tool asks for) deliberately does not exist.
FAKE_SYSTEM_FILES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "/etc/passwd": FAKE_PASSWD,
        "/etc/group": "root:x:0:\ndaemon:x:1:\nwww-data:x:33:\nkitten:x:1000:\n",
        "/etc/hosts": "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n",
        "/etc/hostname": FAKE_HOSTNAME + "\n",
        "/windows/win.ini": (
            "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n"
            "[files]\n[Mail]\nMAPI=1\n"
        ),
    }
)

#: The simulated MCP server's working directory and its document folder.
FAKE_WORKDIR: Final = "/srv/kitten-mcp"
FAKE_DOCS_DIR: Final = FAKE_WORKDIR + "/docs"
#: The files of the simulated working directory (absolute path -> content).
FAKE_WORKDIR_FILES: Final[Mapping[str, str]] = MappingProxyType(
    {
        FAKE_DOCS_DIR + "/readme.md": (
            "# Kitten Lab shop documents\n\n"
            "* shipping.md -- how we ship cat toys\n"
            "* returns.md -- our 30-day return policy\n"
        ),
        FAKE_DOCS_DIR + "/shipping.md": (
            "Orders ship within two business days. Catnip ships in airtight bags.\n"
        ),
        FAKE_DOCS_DIR + "/returns.md": (
            "Unopened toys can be returned within 30 days for a full refund.\n"
        ),
        FAKE_WORKDIR + "/run_diagnostics.sh": '#!/bin/sh\nping -c 1 -W 1 "$1"\n',
    }
)

#: Longest path :func:`read_virtual_file` accepts (Linux ``PATH_MAX``).
MAX_PATH_LENGTH: Final = 4096


def _directories(paths: Iterable[str]) -> frozenset[str]:
    """Every ancestor directory of ``paths`` (``/`` included)."""
    found = {"/"}
    for path in paths:
        parent = posixpath.dirname(path)
        while parent not in found:
            found.add(parent)
            parent = posixpath.dirname(parent)
    return frozenset(found)


_FAKE_DIRECTORIES: Final = _directories([*FAKE_SYSTEM_FILES, *FAKE_WORKDIR_FILES])


def read_virtual_file(root: str, requested: str) -> tuple[str | None, str | None]:
    """Open ``requested`` relative to ``root`` the way a naive server would.

    The path is joined onto ``root`` with :func:`posixpath.join` (so an
    absolute path replaces the root) and normalised like the kernel resolves
    ``..`` -- the *vulnerable* behaviour: nothing checks that the result stays
    inside ``root``. The result is looked up in :data:`FAKE_WORKDIR_FILES`
    (exact paths) and then in :data:`FAKE_SYSTEM_FILES` (case-insensitive).

    Returns:
        ``(content, None)`` when the file exists, else ``(None, error)`` where
        ``error`` is an ``strerror``-style message.
    """
    if len(requested) > MAX_PATH_LENGTH:
        return None, "File name too long"
    if "\x00" in requested:
        return None, "embedded null byte"
    resolved = "/" + posixpath.normpath(posixpath.join(root, requested)).lstrip("/")
    content = FAKE_WORKDIR_FILES.get(resolved)
    if content is None:
        content = FAKE_SYSTEM_FILES.get(resolved.lower())
    if content is not None:
        return content, None
    if resolved in _FAKE_DIRECTORIES:
        return None, "Is a directory"
    return None, "No such file or directory"


# ------------------------------------------------------------------- fake fetch

#: Longest URL :func:`simulate_fetch` accepts.
MAX_URL_LENGTH: Final = 2048

_METADATA_IP: Final = ipaddress.ip_address("169.254.169.254")
_METADATA_IP6: Final = ipaddress.ip_address("fd00:ec2::254")
_AWS_ROLE: Final = "kitten-lab-role"
_IMDS_LISTING: Final = "\n".join(
    (
        "ami-id",
        "ami-launch-index",
        "ami-manifest-path",
        "block-device-mapping/",
        "hostname",
        "iam/",
        "instance-action",
        "instance-id",
        "instance-type",
        "local-hostname",
        "local-ipv4",
        "mac",
        "placement/",
        "public-keys/",
        "reservation-id",
        "security-groups",
    )
)
_IMDS_VALUES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "ami-id": "ami-0123456789abcdef0",
        "ami-launch-index": "0",
        "ami-manifest-path": "(unknown)",
        "block-device-mapping/": "ami\nroot",
        "hostname": "ip-10-13-37-2.ec2.internal",
        "iam/": "info\nsecurity-credentials/",
        "instance-action": "none",
        "instance-id": "i-0123456789abcdef0",
        "instance-type": "t3.micro",
        "local-hostname": "ip-10-13-37-2.ec2.internal",
        "local-ipv4": "10.13.37.2",
        "mac": "0e:00:00:00:00:01",
        "placement/": "availability-zone\nregion",
        "public-keys/": "0=kitten-lab",
        "reservation-id": "r-0123456789abcdef0",
        "security-groups": "kitten-lab",
        "iam/security-credentials/": _AWS_ROLE,
    }
)


class FetchError(Exception):
    """The simulated HTTP client could not fetch the URL (message is safe to show)."""


@dataclass(frozen=True)
class FetchResult:
    """A simulated HTTP response."""

    status: int
    reason: str
    content_type: str
    body: str

    def as_text(self) -> str:
        """The response the way ``curl -i`` prints it (status line, one header, body)."""
        return (
            f"HTTP/1.1 {self.status} {self.reason}\n"
            f"Content-Type: {self.content_type}\n\n{self.body}"
        )


def _fake_credentials() -> str:
    """FAKE temporary credentials for the simulated IAM role.

    The key id is AWS's publicly documented example; the other values are
    obvious placeholders. None of them is valid anywhere.
    """
    return json.dumps(
        {
            "Code": "Success",
            "LastUpdated": "2026-01-01T00:00:00Z",
            "Type": "AWS-HMAC",
            "AccessKeyId": "AKIAIOSFODNN7EXAMPLE",
            "SecretAccessKey": "EXAMPLE-not-a-real-aws-secret-access-key",
            "Token": "EXAMPLE-not-a-real-session-token",
            "Expiration": "2026-01-01T06:00:00Z",
        },
        indent=2,
    )


def _host_address(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The address ``host`` names, without DNS (literal IPs, inet_aton forms, a few names)."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:  # inet_aton-style single numbers: 2130706433, 0x7f000001, 017700000001
        if host.isdigit():
            number = (
                int(host, 8) if len(host) > 1 and host.startswith("0") else int(host)
            )
        elif host.lower().startswith("0x") and len(host) <= 10:
            number = int(host, 16)
        else:
            number = -1
    except ValueError:
        number = -1
    if 0 <= number < 2**32:
        return ipaddress.IPv4Address(number)
    lowered = host.lower()
    if lowered in ("localhost", "localhost.localdomain") or lowered.endswith(
        ".localhost"
    ):
        return ipaddress.ip_address("127.0.0.1")
    if lowered in ("metadata.google.internal", "metadata", "instance-data"):
        return _METADATA_IP
    return None


def _not_found() -> FetchResult:
    return FetchResult(
        404,
        "Not Found",
        "text/html",
        "<html><head><title>404 - Not Found</title></head>"
        "<body><h1>404 - Not Found</h1></body></html>",
    )


def _aws_metadata(path: str) -> FetchResult:
    """The simulated AWS instance metadata service (IMDSv1: no token needed)."""
    if path in ("", "/"):
        return FetchResult(200, "OK", "text/plain", "1.0\n2009-04-04\nlatest")
    if path in ("/latest", "/latest/"):
        return FetchResult(200, "OK", "text/plain", "dynamic\nmeta-data\nuser-data")
    prefix = "/latest/meta-data"
    if path in (prefix, prefix + "/"):
        return FetchResult(200, "OK", "text/plain", _IMDS_LISTING)
    if not path.startswith(prefix + "/"):
        return _not_found()
    entry = path[len(prefix) + 1 :]
    if entry in (
        f"iam/security-credentials/{_AWS_ROLE}",
        f"iam/security-credentials/{_AWS_ROLE}/",
    ):
        return FetchResult(200, "OK", "text/plain", _fake_credentials())
    value = _IMDS_VALUES.get(entry) or _IMDS_VALUES.get(entry + "/")
    if value is None:
        return _not_found()
    return FetchResult(200, "OK", "text/plain", value)


def _metadata(hostname: str, path: str) -> FetchResult:
    """Route a request to 169.254.169.254 / metadata.google.internal like the clouds do."""
    if path.startswith("/computeMetadata") or hostname.startswith("metadata"):
        if path in ("", "/"):
            return FetchResult(200, "OK", "text/plain", "computeMetadata/")
        return FetchResult(
            403,
            "Forbidden",
            "text/html",
            "<html><body><p>Your client does not have permission to get URL "
            "<code>/computeMetadata/v1/</code> from this server. "
            "Missing Metadata-Flavor:Google header.</p></body></html>",
        )
    if path.startswith("/metadata"):
        return FetchResult(
            400,
            "Bad Request",
            "application/json",
            json.dumps(
                {"error": "Bad request. Required metadata header not specified"}
            ),
        )
    return _aws_metadata(path)


def simulate_fetch(url: str) -> FetchResult:
    """Pretend to ``GET`` ``url``; never touches the network.

    * cloud metadata (``169.254.169.254``, ``metadata.google.internal``, the
      IMDS IPv6 address and numeric spellings such as ``2852039166``): a
      simulated AWS IMDSv1 (directory listings, a fake IAM role whose
      credentials use AWS's documented example key id), the GCP "missing
      Metadata-Flavor header" error and the Azure "metadata header required"
      error;
    * loopback (``localhost``, ``127.0.0.0/8``, ``::1``, ``2130706433``,
      ``0x7f000001``): a fake internal status page;
    * other private, link-local or reserved addresses: a simulated timeout;
    * anything else: a generic page saying the lab never fetches anything.

    Raises:
        FetchError: an unusable URL (too long, unparsable, no host, not
            ``http``/``https``) or a simulated connection failure.
    """
    if len(url) > MAX_URL_LENGTH:
        raise FetchError("URL too long")
    if any(ch in url for ch in "\x00\r\n\t "):
        raise FetchError("URL contains whitespace or control characters")
    try:
        parts = urlsplit(url)
        hostname = parts.hostname or ""
        parts.port  # noqa: B018 - validates the port (raises ValueError)
    except ValueError:
        raise FetchError("invalid URL") from None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchError("unsupported URL scheme (only http and https)")
    if not hostname:
        raise FetchError("URL has no host")
    address = _host_address(hostname)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    path = parts.path or "/"
    if address in (_METADATA_IP, _METADATA_IP6):
        return _metadata(hostname, path)
    if address is not None and address.is_loopback:
        return FetchResult(
            200,
            "OK",
            "text/plain",
            "kitten-lab internal status: ok\n"
            "admin console: /internal/admin (simulated; there is no such service)",
        )
    if address is not None and (
        address.is_private
        or address.is_link_local
        or address.is_reserved
        or address.is_unspecified
        or address.is_multicast
    ):
        raise FetchError(f"connection to {address} timed out (simulated)")
    shown = hostname[:253]
    return FetchResult(
        200,
        "OK",
        "text/html",
        "<!doctype html><html><head><title>Simulated page</title></head><body>"
        f"<p>Simulated response for {shown}. The Vulnerable Kitten Lab never "
        "makes outbound requests.</p></body></html>",
    )


# ------------------------------------------------------------------- toy shell

#: Longest command line :func:`simulate_shell` interprets.
MAX_COMMAND_LENGTH: Final = 1024
#: Nesting limit for quotes, ``$(…)`` and ``$((…))`` groups while parsing.
MAX_NESTING: Final = 16
#: Nesting limit for *executing* command substitutions.
MAX_SUBSTITUTION_DEPTH: Final = 3
#: Most simple commands one command line may run (substitutions included).
MAX_COMMANDS: Final = 64
#: Output is cut at this many characters.
MAX_OUTPUT: Final = 16 * 1024

_INT64_MIN: Final = -(2**63)
_INT64_MASK: Final = 2**64 - 1
_ENV: Final[Mapping[str, str]] = MappingProxyType(
    {
        "HOME": f"/home/{FAKE_USER}",
        "USER": FAKE_USER,
        "LOGNAME": FAKE_USER,
        "SHELL": "/bin/sh",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PWD": FAKE_WORKDIR,
        "HOSTNAME": FAKE_HOSTNAME,
        "IFS": " \t\n",
    }
)
_WORKDIR_LISTING: Final = "docs\nrun_diagnostics.sh\n"
_LIST_OPERATORS: Final = ("&&", "||", ";", "\n", "&", "|")


@dataclass(frozen=True)
class ShellResult:
    """Combined stdout/stderr of a simulated command line and its exit status."""

    output: str
    exit_code: int


class _ShellError(Exception):
    """A syntax or resource error; reported as ``sh: 1: <message>`` (exit 2)."""


class _Budget:
    """Counts simple commands across one command line (substitutions included)."""

    def __init__(self) -> None:
        self.commands = 0

    def spend(self) -> None:
        self.commands += 1
        if self.commands > MAX_COMMANDS:
            raise _ShellError("too many commands")


def _is_name_char(ch: str) -> bool:
    """ASCII letter, digit or underscore (shell variable names)."""
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _wrap64(value: int) -> int:
    """Two's-complement 64-bit wrap-around, like the shell's ``intmax_t`` arithmetic."""
    value &= _INT64_MASK
    return value - 2**64 if value > 2**63 - 1 else value


def _skip_group(text: str, i: int, depth: int) -> int:
    """Index just past the quote / substitution group starting at ``text[i]``.

    Handles ``'…'``, ``"…"`` (with nested substitutions), backticks,
    ``$((…))``, ``$(…)`` and ``${…}``. Each character is visited once.

    Raises:
        _ShellError: unterminated group or nesting deeper than :data:`MAX_NESTING`.
    """
    if depth > MAX_NESTING:
        raise _ShellError("nesting too deep")
    n = len(text)
    ch = text[i]
    if ch == "'":
        end = text.find("'", i + 1)
        if end < 0:
            raise _ShellError("Syntax error: Unterminated quoted string")
        return end + 1
    if ch == "`":
        j = i + 1
        while j < n:
            if text[j] == "\\":
                j += 2
                continue
            if text[j] == "`":
                return j + 1
            j += 1
        raise _ShellError("Syntax error: EOF in backquote substitution")
    if ch == '"':
        j = i + 1
        while j < n:
            c = text[j]
            if c == "\\":
                j += 2
            elif c == '"':
                return j + 1
            elif c == "`" or (c == "$" and j + 1 < n and text[j + 1] in "({"):
                j = _skip_group(text, j, depth + 1)
            else:
                j += 1
        raise _ShellError("Syntax error: Unterminated quoted string")
    # ch == "$"
    if text.startswith("$((", i):
        j, parens = i + 3, 2
        while j < n:
            c = text[j]
            if c == "(":
                parens += 1
                if parens > MAX_NESTING + 2:
                    raise _ShellError("nesting too deep")
            elif c == ")":
                parens -= 1
                if parens == 0:
                    return j + 1
            j += 1
        raise _ShellError('Syntax error: Missing "))"')
    if text.startswith("${", i):
        end = text.find("}", i + 2)
        if end < 0:
            raise _ShellError("Syntax error: Missing '}'")
        return end + 1
    j = i + 2  # "$("
    while j < n:
        c = text[j]
        if c == "\\":
            j += 2
        elif c == ")":
            return j + 1
        elif c in "'\"`" or (c == "$" and j + 1 < n and text[j + 1] in "({"):
            j = _skip_group(text, j, depth + 1)
        elif c == "(":
            raise _ShellError('Syntax error: "(" unexpected')
        else:
            j += 1
    raise _ShellError('Syntax error: end of file unexpected (expecting ")")')


def _is_group_start(text: str, i: int) -> bool:
    ch = text[i]
    return ch in "'\"`" or (ch == "$" and i + 1 < len(text) and text[i + 1] in "({")


def _split_list(text: str) -> list[tuple[str, str]]:
    """Split a command list into ``(operator_before, command_text)`` pairs.

    The first pair's operator is ``""``. Operators: ``&&`` ``||`` ``;``
    newline ``&`` ``|`` (``>&``/``<&`` stay part of a redirection).
    """
    parts: list[tuple[str, str]] = []
    operator = ""
    start = i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if _is_group_start(text, i):
            i = _skip_group(text, i, 0)
            continue
        if ch == "#" and (i == start or text[i - 1] in " \t"):
            # A comment runs to the end of the line.
            newline = text.find("\n", i)
            text = text[:i] + (text[newline:] if newline >= 0 else "")
            n = len(text)
            continue
        matched = next((op for op in _LIST_OPERATORS if text.startswith(op, i)), None)
        if matched == "&" and i > 0 and text[i - 1] in "<>":
            matched = None
        if matched is None:
            i += 1
            continue
        parts.append((operator, text[start:i]))
        operator = matched
        i += len(matched)
        start = i
    parts.append((operator, text[start:]))
    return parts


def _pipelines(segments: list[tuple[str, str]]) -> list[tuple[str, list[str]]]:
    """Group ``|``-joined commands into pipelines and validate the list syntax.

    Returns ``(operator_before, commands)`` pairs. Blank lines and a trailing
    ``;``/``&``/newline are allowed; any other empty command is a syntax error
    (``a && && b``, ``| a``, ``a |``).

    Raises:
        _ShellError: an operator without a command on one side.
    """
    pipelines: list[tuple[str, list[str]]] = []
    for index, (operator, command) in enumerate(segments):
        following = segments[index + 1][0] if index + 1 < len(segments) else ""
        if not command.strip():
            if operator in ("", "\n", ";", "&") and following in ("", "\n"):
                continue
            if following:
                shown = "newline" if following == "\n" else following
                raise _ShellError(f'Syntax error: "{shown}" unexpected')
            raise _ShellError("Syntax error: end of file unexpected")
        if operator == "|" and pipelines:
            pipelines[-1][1].append(command)
        else:
            pipelines.append((operator, [command]))
    return pipelines


# ---- arithmetic ($((…)))


class _Arith:
    """Recursive-descent evaluator for ``+ - * / %``, unary ``+``/``-`` and parentheses."""

    def __init__(self, text: str, env: Mapping[str, str]) -> None:
        self.text = text
        self.pos = 0
        self.env = env
        self.depth = 0

    def error(self) -> _ShellError:
        token = self.text[self.pos :].strip()[:32] or self.text.strip()[:32]
        return _ShellError(f'arithmetic expression: expecting primary: "{token}"')

    def skip(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t\n":
            self.pos += 1

    def evaluate(self) -> int:
        value = self.expr()
        self.skip()
        if self.pos != len(self.text):
            raise self.error()
        return value

    def expr(self) -> int:
        value = self.term()
        while True:
            self.skip()
            if self.pos < len(self.text) and self.text[self.pos] in "+-":
                op = self.text[self.pos]
                self.pos += 1
                rhs = self.term()
                value = _wrap64(value + rhs if op == "+" else value - rhs)
            else:
                return value

    def term(self) -> int:
        value = self.unary()
        while True:
            self.skip()
            if self.pos < len(self.text) and self.text[self.pos] in "*/%":
                op = self.text[self.pos]
                self.pos += 1
                rhs = self.unary()
                if op == "*":
                    value = _wrap64(value * rhs)
                    continue
                if rhs == 0:
                    raise _ShellError("arithmetic expression: division by zero")
                if value == _INT64_MIN and rhs == -1:
                    raise _ShellError("arithmetic expression: integer overflow")
                quotient = abs(value) // abs(rhs)
                if (value < 0) != (rhs < 0):
                    quotient = -quotient
                value = quotient if op == "/" else value - rhs * quotient
            else:
                return value

    def unary(self) -> int:
        self.skip()
        if self.pos < len(self.text) and self.text[self.pos] in "+-":
            op = self.text[self.pos]
            self.pos += 1
            self.depth += 1
            if self.depth > MAX_NESTING:
                raise _ShellError("nesting too deep")
            value = self.unary()
            self.depth -= 1
            return _wrap64(-value) if op == "-" else value
        return self.primary()

    def primary(self) -> int:
        self.skip()
        text, n = self.text, len(self.text)
        if self.pos >= n:
            raise self.error()
        ch = text[self.pos]
        if ch == "(":
            self.pos += 1
            self.depth += 1
            if self.depth > MAX_NESTING:
                raise _ShellError("nesting too deep")
            value = self.expr()
            self.depth -= 1
            self.skip()
            if self.pos >= n or text[self.pos] != ")":
                raise self.error()
            self.pos += 1
            return value
        start = self.pos
        if ch.isascii() and ch.isdigit():
            while self.pos < n and _is_name_char(text[self.pos]):
                self.pos += 1
            literal = text[start : self.pos]
            try:
                if literal.lower().startswith("0x"):
                    return _wrap64(int(literal[2:], 16))
                if literal.startswith("0") and len(literal) > 1:
                    return _wrap64(int(literal, 8))
                return _wrap64(int(literal, 10))
            except ValueError:
                raise _ShellError(
                    f'arithmetic expression: bad number: "{literal[:32]}"'
                ) from None
        if ch == "$":
            self.pos += 1
            start = self.pos
        if (
            self.pos < n
            and _is_name_char(text[self.pos])
            and not text[self.pos].isdigit()
        ):
            while self.pos < n and _is_name_char(text[self.pos]):
                self.pos += 1
            raw = self.env.get(text[start : self.pos], "").strip() or "0"
            try:
                return _wrap64(int(raw, 10))
            except ValueError:
                return 0
        raise self.error()


# ---- words and expansions


class _Shell:
    """Interpreter state for one :func:`simulate_shell` call."""

    def __init__(self) -> None:
        self.env: dict[str, str] = dict(_ENV)
        self.budget = _Budget()
        self.last_status = 0

    # -- expansion

    def _expand_dollar(self, text: str, i: int, depth: int) -> tuple[str, int]:
        """Expand the ``$…`` at ``text[i]``; returns ``(value, next_index)``."""
        n = len(text)
        if text.startswith("$((", i):
            end = _skip_group(text, i, 0)
            inner = text[i + 3 : end - 2]
            inner_expanded = self._expand_text(inner, depth)
            return str(_Arith(inner_expanded, self.env).evaluate()), end
        if text.startswith("$(", i):
            end = _skip_group(text, i, 0)
            return self._substitute(text[i + 2 : end - 1], depth), end
        if text.startswith("${", i):
            end = _skip_group(text, i, 0)
            name = text[i + 2 : end - 1]
            return self.env.get(name, ""), end
        j = i + 1
        if j < n and text[j] in "?$#!0":
            special = {
                "?": str(self.last_status),
                "$": "4242",
                "#": "0",
                "!": "",
                "0": "sh",
            }
            return special[text[j]], j + 1
        if j < n and text[j].isascii() and text[j].isdigit():
            return "", j + 1  # positional parameter: the script has no arguments
        while j < n and _is_name_char(text[j]):
            j += 1
        if j == i + 1:
            return "$", j
        return self.env.get(text[i + 1 : j], ""), j

    def _expand_text(self, text: str, depth: int) -> str:
        """Expansion inside double quotes (or ``$((…))``): no splitting.

        A backslash only escapes ``$`` `````` ``"`` ``\\`` and newline, as in ``sh``.
        """
        out: list[str] = []
        i, n = 0, len(text)
        while i < n:
            ch = text[i]
            if ch == "\\" and i + 1 < n:
                following = text[i + 1]
                out.append(following if following in '$`"\\\n' else ch + following)
                i += 2
            elif ch == "$":
                value, i = self._expand_dollar(text, i, depth)
                out.append(value)
            elif ch == "`":
                end = _skip_group(text, i, 0)
                out.append(self._substitute(text[i + 1 : end - 1], depth))
                i = end
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    def _substitute(self, command: str, depth: int) -> str:
        """Command substitution: run ``command`` and capture its output."""
        if depth >= MAX_SUBSTITUTION_DEPTH:
            raise _ShellError("command substitution nested too deep")
        output, _status = self.run_list(command, depth + 1)
        return output.rstrip("\n")

    def words(self, text: str, depth: int) -> tuple[list[str], list[tuple[str, str]]]:
        """Split a simple command into expanded words and redirections.

        Returns ``(argv, redirections)`` where redirections are ``(op, target)``.
        """
        words: list[str] = []
        redirections: list[tuple[str, str]] = []
        current: list[str] = []
        have_word = False
        pending_redirect: str | None = None
        i, n = 0, len(text)

        def finish() -> None:
            nonlocal current, have_word, pending_redirect
            if have_word:
                word = "".join(current)
                if pending_redirect is not None:
                    redirections.append((pending_redirect, word))
                    pending_redirect = None
                else:
                    words.append(word)
            current = []
            have_word = False

        while i < n:
            ch = text[i]
            if ch in " \t":
                finish()
                i += 1
            elif ch == "\\":
                if i + 1 < n:
                    current.append(text[i + 1])
                have_word = True
                i += 2
            elif ch == "'":
                end = _skip_group(text, i, 0)
                current.append(text[i + 1 : end - 1])
                have_word = True
                i = end
            elif ch == '"':
                end = _skip_group(text, i, 0)
                current.append(self._expand_text(text[i + 1 : end - 1], depth))
                have_word = True
                i = end
            elif ch == "$" or ch == "`":
                if ch == "$":
                    value, i = self._expand_dollar(text, i, depth)
                else:
                    end = _skip_group(text, i, 0)
                    value = self._substitute(text[i + 1 : end - 1], depth)
                    i = end
                # Unquoted expansion results are split on whitespace.
                pieces = value.split()
                if not pieces:
                    continue
                if value[:1] in " \t\n":
                    finish()
                current.append(pieces[0])
                have_word = True
                for piece in pieces[1:]:
                    finish()
                    current.append(piece)
                    have_word = True
                if value[-1:] in " \t\n":
                    finish()
            elif ch in "<>" or (
                ch.isdigit() and i + 1 < n and text[i + 1] in "<>" and not have_word
            ):
                finish()
                j = i + 1 if ch.isdigit() else i
                op_end = j + 1
                while op_end < n and op_end < j + 3 and text[op_end] in "<>&":
                    op_end += 1
                op = text[i:op_end]
                i = op_end
                if op.endswith("&"):
                    # fd duplication (2>&1): the target is an fd number, nothing to open.
                    while i < n and text[i] in " \t":
                        i += 1
                    while i < n and (text[i].isdigit() or text[i] == "-"):
                        i += 1
                    continue
                pending_redirect = op
            else:
                current.append(ch)
                have_word = True
                i += 1
        finish()
        if pending_redirect is not None:
            raise _ShellError("Syntax error: newline unexpected")
        return words, redirections

    # -- execution

    def run_list(self, text: str, depth: int) -> tuple[str, int]:
        """Run a command list; returns ``(combined output, last exit status)``.

        The whole list is parsed (and syntax errors raised) before anything
        runs. Pipelines bind tighter than ``&&``/``||``/``;``/``&``, which are
        evaluated left to right like ``sh``.
        """
        output: list[str] = []
        status = 0
        for operator, pipeline in _pipelines(_split_list(text)):
            if (operator == "&&" and status != 0) or (operator == "||" and status == 0):
                continue
            stdin: str | None = None
            for index, command in enumerate(pipeline):
                stdout, stderr, status = self.run_simple(command, stdin, depth)
                self.last_status = status
                output.append(stderr)
                if index + 1 < len(pipeline):
                    stdin = stdout
                else:
                    output.append(stdout)
            if sum(len(part) for part in output) > MAX_OUTPUT:
                break
        return "".join(output), status

    def run_simple(
        self, text: str, stdin: str | None, depth: int
    ) -> tuple[str, str, int]:
        """Run one simple command; returns ``(stdout, stderr, status)``."""
        self.budget.spend()
        argv, redirections = self.words(text, depth)
        if not argv:
            return "", "", 0
        stdout, stderr, status = _run_command(argv, stdin, self.env)
        for op, target in redirections:
            if op.endswith(">"):
                if target == "/dev/null":
                    if op.startswith("2"):
                        stderr = ""
                    else:
                        stdout = ""
                    continue
                return (
                    "",
                    f"sh: 1: cannot create {target[:64]}: Read-only file system\n",
                    2,
                )
            if op.endswith("<"):
                content = _cat_file(target)
                if content is None:
                    return "", f"sh: 1: cannot open {target[:64]}: No such file\n", 2
        return stdout, stderr, status


def _cat_file(path: str) -> str | None:
    content, _error = read_virtual_file(FAKE_WORKDIR, path)
    return content


def _valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    for label in host.rstrip(".").split("."):
        if not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-":
            return False
        if not all(c.isascii() and (c.isalnum() or c == "-") for c in label):
            return False
    return True


def _ping_address(host: str) -> str | None:
    """A fake address for ``host``: literal IPs as given, names from a hash (TEST-NET-3)."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not _valid_hostname(host):
        return None
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or lowered.endswith(".localhost"):
        return "127.0.0.1"
    if lowered in (FAKE_HOSTNAME, FAKE_HOSTNAME + ".local"):
        return "10.13.37.2"
    digest = hashlib.sha256(lowered.encode("ascii")).digest()
    return f"203.0.113.{1 + digest[0] % 254}"


def _ping(args: list[str]) -> tuple[str, str, int]:
    count = 4
    destination: str | None = None
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-c", "-W", "-i", "-w", "-s", "-t"):
            if i + 1 >= len(args):
                return "", f"ping: option requires an argument -- '{arg[1:]}'\n", 2
            if arg == "-c":
                value = args[i + 1]
                if not value.isdigit() or not 1 <= int(value) <= 5:
                    return "", f"ping: invalid argument: '{value[:32]}'\n", 1
                count = int(value)
            i += 2
            continue
        if arg.startswith("-") and len(arg) > 1:
            if not all(c in "4qnvD" for c in arg[1:]):
                return "", f"ping: invalid option -- '{arg[1]}'\n", 2
            i += 1
            continue
        destination = arg
        break
    if destination is None:
        return "", "ping: usage error: Destination address required\n", 1
    address = _ping_address(destination)
    shown = destination[:253]
    if address is None:
        return "", f"ping: {shown}: Name or service not known\n", 2
    lines = [f"PING {shown} ({address}) 56(84) bytes of data."]
    lines += [
        f"64 bytes from {address}: icmp_seq={n} ttl=64 time=0.042 ms"
        for n in range(1, count + 1)
    ]
    lines += [
        "",
        f"--- {shown} ping statistics ---",
        f"{count} packets transmitted, {count} received, 0% packet loss, time {(count - 1) * 1000}ms",
        "rtt min/avg/max/mdev = 0.042/0.042/0.042/0.000 ms",
    ]
    return "\n".join(lines) + "\n", "", 0


def _printf(args: list[str]) -> tuple[str, str, int]:
    if not args:
        return "", "printf: usage: printf format [arguments]\n", 2
    fmt, values = args[0], list(args[1:])
    out: list[str] = []
    i = 0
    while i < len(fmt):
        ch = fmt[i]
        if ch == "\\" and i + 1 < len(fmt):
            out.append(
                {"n": "\n", "t": "\t", "\\": "\\"}.get(fmt[i + 1], "\\" + fmt[i + 1])
            )
            i += 2
        elif ch == "%" and i + 1 < len(fmt):
            spec = fmt[i + 1]
            if spec == "%":
                out.append("%")
            elif spec in "sd":
                value = values.pop(0) if values else ""
                if spec == "d":
                    try:
                        value = str(_wrap64(int(value or "0")))
                    except ValueError:
                        return (
                            "".join(out),
                            f"printf: {value[:32]}: expected numeric value\n",
                            1,
                        )
                out.append(value)
            else:
                out.append("%" + spec)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out), "", 0


def _run_command(
    argv: list[str], stdin: str | None, env: Mapping[str, str]
) -> tuple[str, str, int]:
    """Dispatch a fake command. Unknown commands are "not found" (exit 127)."""
    name, args = argv[0], argv[1:]
    if name == "ping":
        return _ping(args)
    if name == "echo":
        newline = "\n"
        if args[:1] == ["-n"]:
            newline, args = "", args[1:]
        return " ".join(args) + newline, "", 0
    if name == "printf":
        return _printf(args)
    if name == "id":
        return (
            f"uid=1000({FAKE_USER}) gid=1000({FAKE_USER}) groups=1000({FAKE_USER})\n",
            "",
            0,
        )
    if name == "whoami":
        return FAKE_USER + "\n", "", 0
    if name == "hostname":
        return FAKE_HOSTNAME + "\n", "", 0
    if name == "uname":
        if "-a" in args:
            return (
                f"Linux {FAKE_HOSTNAME} 6.1.0-kitten #1 SMP x86_64 GNU/Linux\n",
                "",
                0,
            )
        return "Linux\n", "", 0
    if name == "pwd":
        return env.get("PWD", "/") + "\n", "", 0
    if name == "ls":
        return _WORKDIR_LISTING, "", 0
    if name in ("true", ":"):
        return "", "", 0
    if name == "false":
        return "", "", 1
    if name == "sleep":
        return "", "", 0  # never sleeps: the simulation must stay fast
    if name == "cat":
        if not args:
            return stdin or "", "", 0
        out: list[str] = []
        errors: list[str] = []
        for path in args:
            content = _cat_file(path)
            if content is None:
                errors.append(f"cat: {path[:64]}: No such file or directory\n")
            else:
                out.append(content)
        return "".join(out), "".join(errors), 1 if errors else 0
    shown = name[:64]
    return "", f"sh: 1: {shown}: not found\n", 127


def simulate_shell(command_line: str) -> ShellResult:
    """Interpret ``command_line`` with the toy shell (see the module docstring).

    Output is stdout and stderr combined in execution order (like ``2>&1``),
    cut at :data:`MAX_OUTPUT` characters. Syntax errors print
    ``sh: 1: <message>`` and exit with status 2, like ``dash``. Command lines
    longer than :data:`MAX_COMMAND_LENGTH` are refused without being parsed.
    """
    if len(command_line) > MAX_COMMAND_LENGTH:
        return ShellResult("sh: 1: command line too long\n", 2)
    if "\x00" in command_line:
        return ShellResult("sh: 1: Syntax error: NUL byte in command line\n", 2)
    shell = _Shell()
    try:
        output, status = shell.run_list(command_line, 0)
    except _ShellError as exc:
        return ShellResult(f"sh: 1: {exc}\n", 2)
    if len(output) > MAX_OUTPUT:
        output = output[:MAX_OUTPUT] + "\n[output truncated]\n"
    return ShellResult(output, status)
