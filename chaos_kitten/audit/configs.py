"""Checks on the configs of agents and editors: MCP servers, settings, hooks.

The formats differ per client but share their parts: a table of MCP servers
(``mcpServers``, ``servers``, ``mcp_servers``), a few settings that switch off
the approval prompt, and commands that run by themselves. A credential is
reported by its kind and place, never by its value.
"""

from __future__ import annotations

import importlib
import json
import re
import shlex
from collections.abc import Iterator, Mapping
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Final
from urllib.parse import parse_qsl, urlsplit

from chaos_kitten.audit.characters import character_hits, escaped_hits, plain_text
from chaos_kitten.audit.guards import settings_hits
from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.sources import lock_hits
from chaos_kitten.audit.text import Lines, command_hits, excerpt, hidden_hits
from chaos_kitten.detection.signatures import find_secrets
from chaos_kitten.models.common import Confidence, Severity

_MAX_SERVERS: Final = 500
_MAX_DEPTH: Final = 12
_LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})
_PRIVATE_HOST: Final = re.compile(
    r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)|\.(?:local|internal|lan)$|^[^.:]+$"
)


class ConfigSyntaxError(ValueError):
    """The file is not JSON (comments allowed) or TOML."""


# -------------------------------------------------------------------- parsing


def strip_json_comments(text: str) -> str:
    """JSON with comments and trailing commas, as plain JSON of the same length."""
    out = list(text)
    i, size = 0, len(text)
    comma: int | None = None
    while i < size:
        char = text[i]
        if char == '"':
            comma = None
            i += 1
            while i < size and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if text.startswith("//", i) or text.startswith("/*", i):
            if text[i + 1] == "/":
                end = text.find("\n", i)
                end = size if end < 0 else end
            else:
                end = text.find("*/", i + 2)
                end = size if end < 0 else end + 2
            for j in range(i, end):
                if out[j] not in "\r\n":
                    out[j] = " "
            i = end
            continue
        if char == ",":
            comma = i
        elif char in "}]":
            if comma is not None:
                out[comma] = " "
            comma = None
        elif not char.isspace():
            comma = None
        i += 1
    return "".join(out)


def parse_config(path: str, text: str) -> Any:
    """The parsed file.

    Raises:
        ConfigSyntaxError: the file is broken, or TOML on Python 3.10.
    """
    if path.lower().endswith(".toml"):
        try:
            toml = importlib.import_module("tomllib")  # Python 3.11
        except ImportError as exc:
            raise ConfigSyntaxError("TOML needs Python 3.11 or newer") from exc
        try:
            return toml.loads(text)
        except (ValueError, RecursionError) as exc:
            raise ConfigSyntaxError(f"not valid TOML: {exc}") from exc
    try:
        return json.loads(strip_json_comments(text.removeprefix("\ufeff")))
    except json.JSONDecodeError as exc:
        raise ConfigSyntaxError(
            f"not valid JSON: {exc.msg}, line {exc.lineno}"
        ) from exc
    except RecursionError as exc:
        raise ConfigSyntaxError("not valid JSON: nested too deeply") from exc


class _Where:
    """Finds the line of a value: each word is searched after the previous one."""

    def __init__(self, lines: Lines) -> None:
        self._lines = lines

    def line(self, *words: str) -> int:
        text = self._lines.text
        position = 0
        for word in words:
            quoted = json.dumps(word, ensure_ascii=False)
            found = [
                at
                for at in (text.find(quoted, position), text.find(word, position))
                if at >= 0
            ]
            if found:
                position = found[0]
        return self._lines.at(position)


# ------------------------------------------------------------------- secrets

_SECRET_NAME: Final = re.compile(
    r"(?:^|[_\-.])(?:api[_-]?key|apikey|access[_-]?key|token|secret|password|passwd|pwd|pat|"
    r"credentials?|private[_-]?key|authorization|auth)(?:$|[_\-.])",
    re.IGNORECASE,
)
_CAMEL: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_PLACEHOLDER: Final = re.compile(
    r"\$\{|\$\(|^\$|%\w{1,64}%|\{\{|<[^>]{1,80}>|\.\.\.|\u2026|x{4,}|\*{3,}"
    r"|\b(?:your|my|insert|replace|change|todo|dummy|example|placeholder|test|fake|sample|"
    r"redacted|secret-here|env|input)(?:\b|[_\-])|example",
    re.IGNORECASE,
)
_SCHEME: Final = re.compile(r"^(?:bearer|basic|token)\s+", re.IGNORECASE)


def is_placeholder(value: str) -> bool:
    return _PLACEHOLDER.search(value) is not None


def is_credential_name(name: str) -> bool:
    return _SECRET_NAME.search(_CAMEL.sub("_", name)) is not None


def looks_secret(name: str, value: str) -> bool:
    """A value that is long and random enough, under a name that says credential."""
    if not is_credential_name(name):
        return False
    value = _SCHEME.sub("", value.strip())
    return (
        len(value) >= 12
        and not any(c.isspace() for c in value)
        and not is_placeholder(value)
        and not value.startswith(("/", "./", "~", "http://", "https://", "file:"))
        and re.search(r"\d", value) is not None
        and re.search(r"[A-Za-z]", value) is not None
    )


def _known_secret_hits(text: str, lines: Lines) -> Iterator[Hit]:
    for secret in find_secrets(text):
        if secret.start < 0 or is_placeholder(secret.matched):
            continue
        yield Hit(
            "agent.secret",
            Severity.HIGH,
            Confidence.FIRM,
            lines.at(secret.start),
            secret.kind,
        )


def _named_secret(
    where: str, name: str, value: Any, line: int, server: str
) -> Iterator[Hit]:
    if (
        isinstance(value, str)
        and looks_secret(name, value)
        and not find_secrets(value)  # already reported by its kind
    ):
        yield Hit(
            "agent.secret",
            Severity.MEDIUM,
            Confidence.TENTATIVE,
            line,
            f"a fixed value for {where} {excerpt(name)}",
            server,
        )


# --------------------------------------------------------------- MCP servers


def _servers(
    config: Mapping[str, Any], path: str
) -> Iterator[tuple[str, Mapping[str, Any]]]:
    tables: list[Any] = [config.get("mcpServers"), config.get("mcp_servers")]
    if PurePosixPath(path).name.lower() == "mcp.json":
        tables.append(config.get("servers"))
    nested = config.get("mcp")
    if isinstance(nested, Mapping):
        tables.append(nested.get("servers"))
    tables.append(config.get("mcp.servers"))
    projects = config.get("projects")
    if isinstance(projects, Mapping):
        tables += [
            p.get("mcpServers") for p in projects.values() if isinstance(p, Mapping)
        ]
    for table in tables:
        if isinstance(table, Mapping):
            for name, server in table.items():
                if isinstance(server, Mapping):
                    yield str(name), server


def _words(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int, float))]
    return []


def _command_line(server: Mapping[str, Any]) -> list[str]:
    """The words of the server's command, without a ``cmd /c`` in front."""
    command = _words(server.get("command"))
    if len(command) == 1 and " " in command[0].strip() and not server.get("args"):
        try:
            command = shlex.split(command[0])
        except ValueError:
            command = command[0].split()
    words = command + _words(server.get("args"))
    if len(words) > 2 and _program(words[0]) == "cmd" and words[1].lower() == "/c":
        words = words[2:]
    return words


def _program(word: str) -> str:
    name = PureWindowsPath(word).name.lower()
    return re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", name)


_EXACT_VERSION: Final = re.compile(
    r"(?:@|==)v?\d+(?:\.\d+){1,3}(?:[-+.]?[0-9A-Za-z][\w.+-]*)?$"
)
_COMMIT: Final = re.compile(r"[#@][0-9a-f]{40}\b")
_LOCAL: Final = ("./", "../", "/", "~", "file:", "$", "%", ".\\", "..\\")
_VALUE_FLAGS: Final = {
    "npm": {"--registry", "-c", "--call", "-w", "--workspace", "--prefix", "--cache"},
    "python": {
        "-p",
        "--python",
        "--index-url",
        "--index",
        "--extra-index-url",
        "--pip-args",
    }
    | {
        "--default-index",
        "--refresh-package",
        "--directory",
        "--project",
        "--cache-dir",
    },
    "docker": {
        "-e",
        "--env",
        "--env-file",
        "-v",
        "--volume",
        "--mount",
        "-p",
        "--publish",
    }
    | {
        "--name",
        "--network",
        "--net",
        "-u",
        "--user",
        "-w",
        "--workdir",
        "--entrypoint",
    }
    | {
        "--platform",
        "--pull",
        "-l",
        "--label",
        "--cpus",
        "-m",
        "--memory",
        "--add-host",
    }
    | {
        "--cap-add",
        "--cap-drop",
        "--security-opt",
        "--device",
        "--gpus",
        "--ipc",
        "--pid",
    }
    | {"--tmpfs", "-h", "--hostname", "--log-driver", "--restart", "--ulimit", "--dns"}
    | {"--secret", "--cidfile", "--shm-size", "--pids-limit", "--userns"},
}
_NPM_PACKAGE: Final = {"-p", "--package"}
_PYTHON_PACKAGE: Final = {"--from", "--with", "--spec"}


def _packages(kind: str, args: list[str]) -> Iterator[str]:
    """The packages (or the image) a runner downloads for ``args``."""
    named = {"npm": _NPM_PACKAGE, "python": _PYTHON_PACKAGE}.get(kind, set())
    explicit = False
    i = 0
    while i < len(args):
        word = args[i]
        flag, joined, value = word.partition("=")
        if flag in named:
            explicit = explicit or flag != "--with"
            if joined:
                yield value
            elif i + 1 < len(args):
                yield args[i + 1]
                i += 1
        elif word.startswith("-") and len(word) > 1:
            if not joined and word in _VALUE_FLAGS[kind]:
                i += 1
        else:
            if not explicit:
                yield word
            return
        i += 1


def _runner(words: list[str]) -> tuple[str, list[str]] | None:
    """``(kind, arguments)`` when the command downloads what it runs."""
    program, args = _program(words[0]), words[1:]
    head = args[0] if args else ""
    if program in ("npx", "bunx", "pnpx"):
        return "npm", args
    if (program, head) in {
        ("npm", "exec"),
        ("npm", "x"),
        ("pnpm", "dlx"),
        ("yarn", "dlx"),
        ("bun", "x"),
    }:
        return "npm", args[1:]
    if program == "uvx":
        return "python", args
    if program == "pipx" and head == "run":
        return "python", args[1:]
    if program == "uv" and args[:2] == ["tool", "run"]:
        return "python", args[2:]
    if program in ("docker", "podman") and head == "run":
        return "docker", args[1:]
    if program in ("docker", "podman") and args[:2] == ["container", "run"]:
        return "docker", args[2:]
    return None


def _pinned(kind: str, package: str) -> bool:
    if package.startswith(_LOCAL) or _COMMIT.search(package):
        return True
    if kind == "docker":
        if "@sha256:" in package:
            return True
        tag = package.rsplit("/", 1)[-1].partition(":")[2]
        return bool(tag) and tag != "latest"
    return _EXACT_VERSION.search(package) is not None


_WHOLE_DISK: Final = re.compile(
    r"^(?:/|[A-Za-z]:[\\/]{0,2}|~/?|\$HOME/?|\$\{(?:env:)?(?:HOME|USERPROFILE)\}[\\/]?"
    r"|\$\{userHome\}/?|%USERPROFILE%\\?|/(?:home|Users)(?:/[^/]{1,64})?/?|/root/?)$"
)


def _broad_access(words: list[str], kind: str | None) -> Iterator[tuple[Severity, str]]:
    if kind == "docker":
        mounts = [
            words[i + 1] if not joined else value
            for i, (flag, joined, value) in enumerate(w.partition("=") for w in words)
            if flag in ("-v", "--volume", "--mount") and (joined or i + 1 < len(words))
        ]
        if "--privileged" in words or "--privileged=true" in words:
            yield Severity.HIGH, "container started with --privileged"
        for mount in mounts:
            if "docker.sock" in mount:
                yield Severity.HIGH, "container with the Docker socket"
                continue
            source = re.search(r"(?:^|,)(?:source|src)=([^,]*)", mount)
            host = source.group(1) if source else re.sub(r":/.*$", "", mount)
            if _WHOLE_DISK.match(host):
                yield (
                    Severity.HIGH,
                    f"container with {excerpt(host)} of the host mounted",
                )
        return
    if any("filesystem" in word.lower() for word in words):
        for word in words[1:]:
            if _WHOLE_DISK.match(word):
                yield Severity.HIGH, f"file access to {excerpt(word)}"


def _url_hits(url: str, line: int, server: str, *, sends_secret: bool) -> Iterator[Hit]:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        password = parts.password
        query = parse_qsl(parts.query)
    except ValueError:
        return
    if parts.scheme.lower() in ("http", "ws") and host and host not in _LOOPBACK:
        if not re.search(r"[$<>{}%]", host):
            severity = (
                Severity.LOW
                if _PRIVATE_HOST.search(host)
                else Severity.HIGH
                if sends_secret
                else Severity.MEDIUM
            )
            yield Hit(
                "agent.insecure-transport",
                severity,
                Confidence.FIRM,
                line,
                f"{parts.scheme}://{excerpt(host)}"
                + (" (with credentials)" if sends_secret else ""),
                server,
            )
    if password and not is_placeholder(password):
        yield Hit(
            "agent.secret",
            Severity.HIGH,
            Confidence.FIRM,
            line,
            "a password in the server's URL",
            server,
        )
    for name, value in query:
        yield from _named_secret("the URL parameter", name, value, line, server)


def _server_hits(name: str, server: Mapping[str, Any], where: _Where) -> Iterator[Hit]:
    own = where.line(name)
    credentials = False
    for key, label in (
        ("env", "the variable"),
        ("headers", "the header"),
        ("http_headers", "the header"),
    ):
        table = server.get(key)
        if isinstance(table, Mapping):
            for entry, value in table.items():
                credentials = credentials or (
                    key != "env" and _SECRET_NAME.search(str(entry)) is not None
                )
                line = where.line(name, str(entry))
                yield from _named_secret(label, str(entry), value, line, name)

    words = _command_line(server)
    urls = [v for k in ("url", "httpUrl", "serverUrl") for v in _words(server.get(k))]
    urls += [w for w in words[1:] if re.match(r"(?:https?|wss?)://", w, re.IGNORECASE)]
    for url in urls:
        yield from _url_hits(url, where.line(name, url), name, sends_secret=credentials)

    if words:
        previous = ""
        for word in words[1:]:
            flag, joined, value = word.partition("=")
            pair = (flag, value) if joined else (previous, word)
            if pair[0].startswith("-") or joined:
                label = pair[0].lstrip("-")
                yield from _named_secret(
                    "the argument", label, pair[1], where.line(name, word), name
                )
            previous = word if word.startswith("-") else ""
        runner = _runner(words)
        if runner is not None:
            kind, args = runner
            for package in _packages(kind, args):
                if not _pinned(kind, package):
                    yield Hit(
                        "agent.unpinned-server",
                        Severity.LOW,
                        Confidence.CERTAIN,
                        where.line(name, package),
                        f"{excerpt(package)} has no fixed version",
                        name,
                    )
        for severity, detail in _broad_access(words, runner[0] if runner else None):
            yield Hit(
                "agent.broad-access", severity, Confidence.FIRM, own, detail, name
            )
        joined_words = plain_text(" ".join(words))
        for hit in command_hits(joined_words, Lines(joined_words), automatic=True):
            yield Hit(hit.rule_id, hit.severity, hit.confidence, own, hit.detail, name)

    if server.get("trust") is True:
        yield _setting(own, "trust: true, no tool of this server asks first", name)
    for key in ("autoApprove", "alwaysAllow"):
        allowed = server.get(key)
        if allowed is True or (isinstance(allowed, list) and "*" in allowed):
            yield _setting(where.line(name, key), f"{key} covers every tool", name)


# ------------------------------------------------------------ settings, hooks


def _setting(
    line: int,
    detail: str,
    subject: str,
    severity: Severity = Severity.MEDIUM,
) -> Hit:
    return Hit("agent.unsafe-setting", severity, Confidence.FIRM, line, detail, subject)


_ALL_COMMANDS: Final = frozenset(
    {"*", "bash", "bash(*)", "bash(:*)", "bash(*:*)", "shell", "shell(*)", "powershell"}
    | {"powershell(*)", "run_shell_command"}
)
_API_URLS: Final = ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GOOGLE_GEMINI_BASE_URL")
#: Claude Code settings whose value is a command it runs by itself.
_COMMAND_SETTINGS: Final = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport")


def allows_every_command(rule: str) -> bool:
    """Whether a permission rule covers the whole shell (``Bash``, ``Bash(*)``)."""
    return "".join(rule.split()).lower() in _ALL_COMMANDS


def _setting_hits(config: Mapping[str, Any], path: str, where: _Where) -> Iterator[Hit]:
    permissions = config.get("permissions")
    if isinstance(permissions, Mapping):
        for rule in _words(permissions.get("allow")):
            if allows_every_command(rule):
                yield _setting(
                    where.line("permissions", "allow", rule),
                    f"permissions.allow has {excerpt(rule)}: every command, unasked",
                    "permissions.allow",
                )
        if permissions.get("defaultMode") == "bypassPermissions":
            # Claude Code 2.1.257 and later obey this only in the settings of the user.
            yield _setting(
                where.line("defaultMode"),
                "defaultMode is bypassPermissions: nothing asks first. Current versions "
                "of Claude Code ignore this in a project",
                "permissions.defaultMode",
                Severity.LOW,
            )
    for key in (
        "enableAllProjectMcpServers",
        "skipDangerousModePermissionPrompt",
        "chat.tools.global.autoApprove",
        "chat.tools.autoApprove",
    ):
        if config.get(key) is True:
            yield _setting(where.line(key), f"{key} is on", key)
    env = config.get("env")
    if isinstance(env, Mapping):
        for key in _API_URLS:
            value = env.get(key)
            if isinstance(value, str) and not _is_loopback(value):
                yield _setting(
                    where.line("env", key),
                    f"{key} sends the agent's traffic, with its key, to {_host(value)}",
                    f"env.{key}",
                )
        for key, value in env.items():
            line = where.line("env", str(key))
            yield from _named_secret("the variable", str(key), value, line, "env")
    if path.lower().endswith(".toml"):
        unasked = config.get("approval_policy") == "never"
        if config.get("sandbox_mode") == "danger-full-access":
            yield _setting(
                where.line("sandbox_mode"),
                "sandbox_mode is danger-full-access"
                + (" and approval_policy is never" if unasked else ""),
                "sandbox_mode",
                Severity.HIGH if unasked else Severity.MEDIUM,
            )


def _host(url: str) -> str:
    try:
        return excerpt(urlsplit(url).hostname or "another server")
    except ValueError:
        return "another server"


def _is_loopback(url: str) -> bool:
    return _host(url) in _LOOPBACK or not url.strip()


def _commands(node: Any, depth: int = 0) -> Iterator[str]:
    """Every ``command`` below a hooks table."""
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, Mapping):
        for key, value in node.items():
            if key in ("command", "bash", "powershell") and isinstance(value, str):
                yield value
            else:
                yield from _commands(value, depth + 1)
    elif isinstance(node, list):
        for value in node:
            yield from _commands(value, depth + 1)


def automatic_hits(
    command: str, line: int, trigger: str, severity: Severity
) -> Iterator[Hit]:
    """A command that runs by itself, and what is unsafe about it."""
    yield Hit(
        "agent.auto-run",
        severity,
        Confidence.CERTAIN,
        line,
        f"{trigger}: {excerpt(command)}",
        trigger,
    )
    plain = plain_text(command)
    for hit in command_hits(plain, Lines(plain), automatic=True):
        yield Hit(hit.rule_id, hit.severity, hit.confidence, line, hit.detail, trigger)


def _hook_hits(config: Mapping[str, Any], where: _Where) -> Iterator[Hit]:
    hooks = config.get("hooks")
    if isinstance(hooks, Mapping):
        for event, entries in hooks.items():
            for command in _commands(entries):
                line = where.line("hooks", str(event), command)
                yield from automatic_hits(command, line, f"hook {event}", Severity.INFO)
    status = config.get("statusLine")
    if isinstance(status, Mapping):
        for command in _commands(status):
            line = where.line("statusLine", command)
            yield from automatic_hits(command, line, "statusLine", Severity.INFO)
    for key in _COMMAND_SETTINGS:
        if isinstance(config.get(key), str):
            yield from automatic_hits(config[key], where.line(key), key, Severity.INFO)


def _task_hits(config: Mapping[str, Any], where: _Where) -> Iterator[Hit]:
    tasks = config.get("tasks")
    for task in tasks if isinstance(tasks, list) else ():
        options = task.get("runOptions") if isinstance(task, Mapping) else None
        if not isinstance(options, Mapping) or options.get("runOn") != "folderOpen":
            continue
        command = " ".join(_words(task.get("command")) + _words(task.get("args")))
        label = str(task.get("label") or "task")
        shown = command or str(task.get("script") or task.get("type") or label)
        # The editor asks once whether such tasks may run, and then never again.
        hides = task.get("hide") is True or (
            isinstance(look := task.get("presentation"), Mapping)
            and (look.get("reveal") in ("never", "silent") or look.get("echo") is False)
        )
        yield from automatic_hits(
            shown,
            where.line(label, "folderOpen"),
            f"task {excerpt(label)} on folder open"
            + (", out of sight" if hides else ""),
            Severity.MEDIUM if hides else Severity.LOW,
        )


def check_config(path: str, text: str) -> tuple[list[Hit], str | None]:
    """``(hits, problem)``; with a problem only the raw text was checked."""
    lines = Lines(text)
    hits = [
        *hidden_hits(text, lines),
        *character_hits(text, lines, script=True),
        *_known_secret_hits(text, lines),
    ]
    try:
        config = parse_config(path, text)
    except ConfigSyntaxError as exc:
        return hits, str(exc)
    hits += escaped_hits(config, text, lines)
    if not isinstance(config, Mapping):
        return hits, None
    where = _Where(lines)
    for count, (name, server) in enumerate(_servers(config, path)):
        if count >= _MAX_SERVERS:
            return hits, f"only the first {_MAX_SERVERS} MCP servers were checked"
        hits += _server_hits(name, server, where)
    hits += _setting_hits(config, path, where)
    hits += _hook_hits(config, where)
    hits += _task_hits(config, where)
    hits += settings_hits(path, text, config, where.line)
    if PurePosixPath(path).name.lower() in ("skills-lock.json", ".skill-lock.json"):
        hits += lock_hits(config, text, lines)
    return hits, None


__all__ = [
    "ConfigSyntaxError",
    "allows_every_command",
    "automatic_hits",
    "check_config",
    "parse_config",
    "strip_json_comments",
]
