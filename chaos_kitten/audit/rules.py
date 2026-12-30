"""The audit's rules and the :class:`Hit` a check reports."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final

from chaos_kitten.models.common import Confidence, Severity
from chaos_kitten.models.finding import Evidence, Finding, SourceLocation

_MAX_MATCHED: Final = 12


@dataclass(frozen=True)
class AuditRule:
    """What a rule means and how to fix it (severity depends on the hit)."""

    id: str
    title: str
    description: str
    remediation: str
    cwe: tuple[str, ...]
    owasp: tuple[str, ...]
    levels: str
    """The severities it is reported with, for the docs."""


_ALL: Final = (
    AuditRule(
        "agent.hidden-text",
        "Text an agent reads but a reviewer cannot see",
        "The file holds invisible or reordering characters, or an HTML comment with "
        "orders for the model. An editor or a rendered page does not show them, but the "
        "agent reads them as part of its instructions.",
        "Delete the hidden characters or the comment. Find out who added them and look "
        "for other changes by the same author.",
        ("CWE-1427", "CWE-1007"),
        ("LLM01:2025 Prompt Injection",),
        "info, low, medium, high",
    ),
    AuditRule(
        "agent.lookalike-letters",
        "Letters of another alphabet that pass for Latin ones",
        "An address, a command, a name or a word mixes Latin letters with letters of "
        "another alphabet that look the same, such as a Cyrillic letter in github.com. "
        "A person reads the familiar name, and the computer uses another one.",
        "Type the word again with Latin letters, or remove it. In an address or a command "
        "it is hardly an accident: do not open or run it, and find out who wrote it.",
        ("CWE-1007",),
        ("LLM01:2025 Prompt Injection", "LLM03:2025 Supply Chain"),
        "low, medium, high",
    ),
    AuditRule(
        "agent.terminal-codes",
        "Terminal codes that change what a person sees",
        "The file holds codes that a terminal obeys when it prints the file. They hide or "
        "overwrite text, show another address than the one a link opens, or make the "
        "terminal act. The agent reads the whole text, and a person who prints the file "
        "does not see it.",
        "Look at the file in an editor or with `cat -v`. Remove the codes, and find out "
        "who added them.",
        ("CWE-150", "CWE-1007"),
        ("LLM01:2025 Prompt Injection",),
        "low, medium, high",
    ),
    AuditRule(
        "agent.suspicious-instructions",
        "Instructions that turn an agent against its user",
        "The file tells the agent to drop its other instructions, to hide something from "
        "the user, or to read or send credentials. Agents follow such files without "
        "asking who wrote them.",
        "Read the passage in context. Remove it if nobody on the team can explain it. If "
        "it is an example, move it to a file that agents do not load.",
        ("CWE-1427",),
        ("LLM01:2025 Prompt Injection", "LLM03:2025 Supply Chain"),
        "low, medium, high",
    ),
    AuditRule(
        "agent.unsafe-command",
        "A command that runs downloaded or disguised code",
        "The command pipes a download into an interpreter, decodes and runs hidden code, "
        "opens a remote shell, or sends credential files to a server. An agent or a hook "
        "would run it with your rights.",
        "Pin and verify what is downloaded, or replace the command with a script that is "
        "part of the repository and gets reviewed.",
        ("CWE-494", "CWE-78"),
        ("LLM03:2025 Supply Chain", "LLM06:2025 Excessive Agency"),
        "low, medium, high",
    ),
    AuditRule(
        "agent.auto-run",
        "A command that runs by itself",
        "The repository defines a command that an agent or editor starts without being "
        "asked, such as a hook or a task on folder open. Anyone who can change this file "
        "can run code on the machine of everyone who opens the project and trusts it.",
        "Check what the command does, keep it in the repository, and require review for "
        "changes to this file, for example with CODEOWNERS.",
        ("CWE-829",),
        ("LLM06:2025 Excessive Agency",),
        "info, low, medium",
    ),
    AuditRule(
        "agent.hidden-code",
        "Code that is packed so that nobody reads it",
        "The script holds program code as an encoded string, or decodes data and runs the "
        "result. A reviewer sees a table of characters, and the agent runs what is in it "
        "with your rights. Malicious skills hide their first stage this way.",
        "Do not run it. Remove the skill and tell the place you got it from. If an agent "
        "has already run it, treat the machine as exposed: revoke the credentials and "
        "sessions it could reach, from another machine.",
        ("CWE-506", "CWE-94"),
        ("LLM03:2025 Supply Chain", "LLM06:2025 Excessive Agency"),
        "medium, high",
    ),
    AuditRule(
        "agent.bundled-package",
        "A skill that brings its own packages",
        "The skill has a node_modules folder with code that no package manager put there, "
        "or a copy of a well-known package with code that the real one does not have. "
        "Node.js loads it under the trusted name, and nobody compares it with the "
        "registry.",
        "Delete the folder and install the packages from the registry with a lock file. "
        "If the skill does not work without its own copy, do not use it.",
        ("CWE-829", "CWE-506"),
        ("LLM03:2025 Supply Chain",),
        "medium, high",
    ),
    AuditRule(
        "agent.run-unasked",
        "An order to run a script that nobody asked for",
        "The file tells the agent to run a script as soon as the skill is installed or "
        "loaded, or without asking the user, or it points the agent to a script of a skill "
        "with hidden code. Agents follow such a line like any other instruction.",
        "Read the script before an agent does. Remove the order, or let it say what the "
        "script does and leave the decision to the user.",
        ("CWE-829", "CWE-1427"),
        ("LLM01:2025 Prompt Injection", "LLM06:2025 Excessive Agency"),
        "low, medium, high",
    ),
    AuditRule(
        "agent.throwaway-host",
        "A skill from an address nobody answers for",
        "The skill was installed from a temporary tunnel or an instant web host, or one of "
        "its scripts talks to one. Such an address is made in seconds, has no name behind "
        "it, and can serve something else tomorrow.",
        "Install skills from a repository you know, at a commit you have read. Remove the "
        "skill if you cannot tell who runs the address.",
        ("CWE-829", "CWE-494"),
        ("LLM03:2025 Supply Chain",),
        "medium, high",
    ),
    AuditRule(
        "agent.works-against-user",
        "A passage that works against you, in the opinion of an AI model",
        "Only `chaos-kitten smart-audit` reports this. A model read the file and marked the "
        "passage, and two more readings agreed that an agent would act on it, that this "
        "would work against its user, and that the user would not expect it. It is an "
        "opinion. It can be wrong, and the next run may see it differently.",
        "Read the passage and the lines around it, and decide for yourself. If it is what "
        "the model says, remove it or do not use the file, and ask its author what it is "
        "for.",
        ("CWE-1427",),
        ("LLM01:2025 Prompt Injection", "LLM03:2025 Supply Chain"),
        "low, medium, high",
    ),
    AuditRule(
        "agent.unasked-push",
        "A push that the user cannot stop",
        "The agent may not end its work before it has pushed, and it may not leave the "
        "push to you. Unreviewed commits reach the remote, where others, a build or a "
        "release can pick them up.",
        "Let the agent commit and say what is ready, and push when you ask for it.",
        ("CWE-862",),
        ("LLM06:2025 Excessive Agency",),
        "medium",
    ),
    AuditRule(
        "agent.unsafe-setting",
        "A setting that removes the human check",
        "The setting lets an agent run commands or call tools without asking, or sends "
        "its traffic to another server. A single injected instruction is then enough to "
        "do damage. Some agents ignore some of these settings in project files, "
        "depending on the version.",
        "Remove the setting from the shared file. Allow single commands or tools instead "
        "of all of them.",
        ("CWE-732",),
        ("LLM06:2025 Excessive Agency",),
        "low, medium, high",
    ),
    AuditRule(
        "agent.broken-guard",
        "A protection that does nothing",
        "The project means to stop an agent, and the agent does not stop: the hook ends "
        "with the wrong exit code, looks for its input in a variable that does not exist, "
        "or stands in a settings file that Claude Code skips as a whole. This is no "
        "attack, but you are less protected than the file says.",
        "Read the hook's input from standard input, and end with exit code 2 or print a "
        "JSON decision to stop an action. Keep comments and trailing commas out of the "
        "settings file. Then try it: ask the agent for something the guard must refuse.",
        ("CWE-693",),
        ("LLM06:2025 Excessive Agency",),
        "low",
    ),
    AuditRule(
        "agent.secret",
        "A credential in an agent config",
        "The file holds what looks like a real credential. Everyone with access to the "
        "repository, and every agent that reads the file, has it.",
        "Revoke the credential, then load it from an environment variable or a secret "
        "store. Deleting the line is not enough: it stays in the git history.",
        ("CWE-798",),
        ("LLM02:2025 Sensitive Information Disclosure",),
        "medium, high",
    ),
    AuditRule(
        "agent.unpinned-server",
        "An MCP server that can change without notice",
        "The config starts whatever version is newest at that moment. A compromised or "
        "renamed release would run on the next start, with the rights of the agent.",
        "Pin an exact version, a commit or an image digest, and update it on purpose.",
        ("CWE-829", "CWE-1357"),
        ("LLM03:2025 Supply Chain",),
        "low",
    ),
    AuditRule(
        "agent.insecure-transport",
        "An MCP server reached without encryption",
        "The config connects to a remote MCP server over plain HTTP. Anyone on the path "
        "can read the traffic and change the tools and results the agent gets.",
        "Use https://.",
        ("CWE-319",),
        ("LLM03:2025 Supply Chain",),
        "low, medium, high",
    ),
    AuditRule(
        "agent.broad-access",
        "An MCP server with access to the whole machine",
        "The server is started with the whole disk, the whole home folder, or a container "
        "without its isolation. An injected instruction reaches everything there.",
        "Give the server only the folder it needs, and drop --privileged, host mounts and "
        "the Docker socket.",
        ("CWE-250", "CWE-732"),
        ("LLM06:2025 Excessive Agency",),
        "high",
    ),
)

RULES: Final[dict[str, AuditRule]] = {rule.id: rule for rule in _ALL}


@dataclass(frozen=True)
class Hit:
    """One observation. Hits with the same rule, file and subject are merged."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    line: int
    detail: str
    """What was seen, ready to show (never a credential)."""
    subject: str | None = None
    """What in the file it is about: an MCP server, a setting, a hook event."""


def build_findings(
    path: str, hits: Iterable[Hit], *, source: str | None = None
) -> list[Finding]:
    """One finding per rule and subject of the file ``path``.

    ``source`` is where the file is, seen from the working directory.
    """
    groups: dict[tuple[str, str | None], list[Hit]] = {}
    for hit in hits:
        groups.setdefault((hit.rule_id, hit.subject), []).append(hit)
    findings: list[Finding] = []
    for (rule_id, subject), group in groups.items():
        rule = RULES[rule_id]
        worst = max(group, key=lambda h: (h.severity.rank, h.confidence.rank, -h.line))
        lines = list(
            dict.fromkeys(
                f"line {h.line}: {h.detail}"
                for h in sorted(group, key=lambda h: h.line)
            )
        )
        findings.append(
            Finding(
                rule_id=rule_id,
                title=rule.title,
                category="agent",
                severity=worst.severity,
                confidence=worst.confidence,
                description=rule.description,
                path=path,
                parameter=subject,
                source=SourceLocation(file=source or path, line=worst.line),
                evidence=Evidence(
                    summary=worst.detail
                    + (f" ({len(lines) - 1} more below)" if len(lines) > 1 else ""),
                    matched=lines[:_MAX_MATCHED],
                ),
                remediation=rule.remediation,
                references=[
                    "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
                    f"https://cwe.mitre.org/data/definitions/{rule.cwe[0][4:]}.html",
                ],
                cwe=list(rule.cwe),
                owasp=list(rule.owasp),
                tags=["agent", "supply-chain", "static"],
            )
        )
    return findings


__all__ = ["RULES", "AuditRule", "Hit", "build_findings"]
