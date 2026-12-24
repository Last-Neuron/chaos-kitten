"""Addresses that nobody has to answer for: temporary tunnels and instant web hosts.

A skill can be installed from any web address, and the ``skills`` command line tool
writes that address to a lock file. An address on one of these services can be made in
seconds without a name behind it, and is gone or serves something else a day later.
Good projects use them for demos, so only two places count: where a skill comes from,
and what the scripts of a skill or a hook talk to.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from typing import Any, Final

from chaos_kitten.audit.rules import Hit
from chaos_kitten.audit.text import Lines, excerpt
from chaos_kitten.models.common import Confidence, Severity

_TUNNELS = (
    r"trycloudflare\.com|loca\.lt|lhr\.(?:life|rocks)|localhost\.run|serveo\.net"
    r"|pinggy\.(?:link|io|net|online)|ngrok-free\.(?:app|dev)|ngrok\.io"
)
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,62})"
_TUNNEL: Final = re.compile(
    rf"(?<![\w.*-])(?:{_LABEL}\.){{1,4}}(?:{_TUNNELS})(?![\w-]|\.\w)", re.IGNORECASE
)
_INSTANT: Final = re.compile(
    rf"(?<![\w.*-])(?:{_LABEL}\.){{1,4}}surge\.sh(?![\w-]|\.\w)", re.IGNORECASE
)
#: ``your-name.trycloudflare.com`` in a comment or a usage text.
_MADE_UP: Final = re.compile(
    r"^(?:your|my|some|any|the|abc|xyz|xxx+|foo|random|example|sample|subdomain|tunnel|name)\b"
    r"|^(?:abc|xyz)[\d-]",
    re.IGNORECASE,
)
_ADDS_SKILL: Final = re.compile(
    r"\bskills?\s{1,4}(?:add|install|use)\s{1,4}\S{1,300}", re.I
)
_MAX_SKILLS: Final = 2_000


def _hosts(text: str) -> Iterator[tuple[int, str, bool]]:
    """``(offset, host, whether it is a tunnel)``."""
    for pattern, tunnel in ((_TUNNEL, True), (_INSTANT, False)):
        for match in pattern.finditer(text):
            if not _MADE_UP.search(match.group()):
                yield match.start(), match.group().lower(), tunnel


def _kind(tunnel: bool) -> str:
    return "a temporary tunnel" if tunnel else "a host that takes anyone's page"


def script_host_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """Such an address in a script."""
    for at, host, tunnel in _hosts(text):
        yield Hit(
            "agent.throwaway-host",
            Severity.MEDIUM,
            Confidence.FIRM,
            lines.at(at),
            f"the script names {excerpt(host)}, {_kind(tunnel)}",
        )


def install_hits(text: str, lines: Lines) -> Iterator[Hit]:
    """``npx skills add https://name.surge.sh`` in an instruction file."""
    for command in _ADDS_SKILL.finditer(text):
        for at, host, tunnel in _hosts(command.group()):
            yield Hit(
                "agent.throwaway-host",
                Severity.MEDIUM,
                Confidence.FIRM,
                lines.at(command.start() + at),
                f"installs a skill from {excerpt(host)}, {_kind(tunnel)}",
            )


def address_hit(address: str) -> Hit | None:
    """A skill that is offered at such an address."""
    for _, host, tunnel in _hosts(address):
        return Hit(
            "agent.throwaway-host",
            Severity.HIGH,
            Confidence.FIRM,
            1,
            f"the skill is offered at {excerpt(host)}, {_kind(tunnel)}",
        )
    return None


def lock_hits(config: Mapping[str, Any], text: str, lines: Lines) -> Iterator[Hit]:
    """Skills in ``skills-lock.json`` that came from such an address."""
    skills = config.get("skills")
    if not isinstance(skills, Mapping):
        return
    for name, entry in list(skills.items())[:_MAX_SKILLS]:
        if not isinstance(entry, Mapping):
            continue
        for key in ("sourceUrl", "source", "sourceBaseUrl"):
            value = entry.get(key)
            found = next(_hosts(value), None) if isinstance(value, str) else None
            if found is None:
                continue
            _, host, tunnel = found
            at = text.find(f'"{name}"')
            yield Hit(
                "agent.throwaway-host",
                Severity.HIGH,
                Confidence.FIRM,
                lines.at(max(0, text.find(host, max(0, at)))),
                f"the skill was installed from {excerpt(host)}, {_kind(tunnel)}",
                excerpt(str(name)),
            )
            break


__all__ = ["address_hit", "install_hits", "lock_hits", "script_host_hits"]
