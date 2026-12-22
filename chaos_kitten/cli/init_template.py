"""The ``chaos-kitten.yaml`` written by ``chaos-kitten init``, generated from the schema.

Every key of :class:`~chaos_kitten.config.ChaosKittenConfig` appears in the
file with its default value (optional keys without a default as commented-out
examples) and a comment, so the template can never drift from what the
loader accepts. The test suite loads the output with
:func:`~chaos_kitten.config.load_config`.
"""

from __future__ import annotations

import json
import textwrap
from dataclasses import dataclass, field
from typing import Any, Final, get_args, get_origin

from pydantic import BaseModel

from chaos_kitten._version import __version__
from chaos_kitten.config.schema import ChaosKittenConfig

SCHEMA_URL: Final = (
    "https://raw.githubusercontent.com/Last-Neuron/chaos-kitten/main/"
    "schemas/chaos-kitten.schema.json"
)
PLACEHOLDER_TARGET: Final = "${API_BASE_URL:-http://localhost:8080}"

#: Comments for keys whose schema field has no description (dotted paths).
COMMENTS: Final[dict[str, str]] = {
    "version": "Config schema version (always 1).",
    "target": "What to scan. Its host is always in scope.",
    "target.spec_format": "auto | openapi | postman | graphql",
    "target.postman_environment": "Postman only: environment file used to resolve {{variables}}.",
    "auth": "Credentials. Keep secrets in environment variables: ${NAME}.",
    "executor": "How requests are sent.",
    "executor.max_concurrency": "Requests in flight overall.",
    "executor.per_host_concurrency": "Requests in flight per host.",
    "executor.burst": "Token-bucket burst per host.",
    "executor.timeout": "Seconds.",
    "executor.retry": "429/503 are retried for any method; 502/504 and transport errors only for idempotent methods.",
    "executor.max_response_bytes": "Larger response bodies are truncated.",
    "executor.follow_redirects": "Off by default: open-redirect checks need to see the 3xx itself. Every hop is scope-checked.",
    "executor.max_redirects": "Redirect hops followed when follow_redirects is on.",
    "executor.verify_tls": "Prefer ca_bundle over turning certificate checks off.",
    "executor.ca_bundle": "PEM file with extra CAs to trust, e.g. an intercepting proxy's.",
    "executor.http2": "Use HTTP/2 when the server supports it.",
    "executor.user_agent": "Default: chaos-kitten/<version>.",
    "safety": "Scope and safety rails. Read docs/guides/scope-and-safety.md first.",
    "safety.max_requests": "Hard request budget (null removes the cap).",
    "safety.dry_run": "Plan and record every request without sending anything.",
    "scan": "What to test.",
    "scan.exclude_profiles": "Profile ids, categories or tags to skip.",
    "scan.intensity": "low | medium | high (high adds time-based and rate-limit tests).",
    "scan.exclude_endpoints": "Glob patterns of endpoints to skip.",
    "scan.passive_checks": "Response checks on every exchange (headers, secrets, errors).",
    "scan.auth_checks": "Replay requests without credentials (missing authentication).",
    "scan.bola_checks": "Other users' objects (best with a second identity) and administrator functions.",
    "scan.mass_assignment_checks": "Privileged fields added to write requests.",
    "scan.cors_checks": "CORS policy probes.",
    "scan.fuzz_level": "1-5: how many invalid inputs are tried per field.",
    "scan.interactive": "Ask before every request (CLI only).",
    "llm": "Optional AI assistant (pip install 'chaos-kitten[ai]'). Never required.",
    "llm.model": "Default depends on the provider.",
    "llm.base_url": "Ollama or another OpenAI-compatible server, e.g. http://localhost:11434.",
    "llm.temperature": "Sampling temperature.",
    "llm.timeout": "Seconds per LLM call.",
    "llm.augment_planning": "Let the assistant suggest extra (validated, non-destructive) payloads.",
    "llm.triage_findings": "Let the assistant review findings (it may only lower confidence).",
    "reporting": "Report files: <output_dir>/chaos-kitten-report.<ext>.",
    "reporting.formats": "html | json | markdown | sarif | junit | pdf (pdf needs the pdf extra).",
    "reporting.output_dir": "The -o/--output flag overrides it.",
    "reporting.min_confidence": "tentative | firm | certain: drop less certain findings.",
    "reporting.include_poc": "Add curl reproductions (credentials become $PLACEHOLDERS).",
    "reporting.include_exchanges": "Include the request/response evidence.",
}

#: Example values for optional keys that default to null (written commented out).
EXAMPLES: Final[dict[str, Any]] = {
    "target.spec": "./openapi.yaml",
    "target.graphql_endpoint": "/graphql",
    "target.postman_environment": "./staging.postman_environment.json",
    "executor.ca_bundle": "./proxy-ca.pem",
    "executor.proxy": "http://127.0.0.1:8080",
    "executor.user_agent": "chaos-kitten",
    "safety.max_duration": 1800,
    "scan.goal": "find ways for a normal user to read other users' orders",
    "llm.model": "claude-sonnet-4-5",
    "llm.base_url": "http://localhost:11434",
    "reporting.fail_on": "high",
}


@dataclass
class InitAnswers:
    """What ``chaos-kitten init`` asked (or got from flags)."""

    target: str = PLACEHOLDER_TARGET
    spec: str | None = None
    auth: str = "none"  # "none" | "bearer"
    token_env: str = "API_TOKEN"
    second_user_env: str | None = None
    intensity: str = "medium"
    formats: list[str] = field(default_factory=lambda: ["html", "json"])


def yaml_value(value: Any) -> str:
    """A YAML flow value (JSON is valid YAML, and quotes everything safely)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return json.dumps(value)
    return json.dumps(value, ensure_ascii=False)


def _comment(lines: list[str], indent: str, text: str) -> None:
    for line in textwrap.wrap(text, width=max(40, 86 - len(indent))):
        lines.append(f"{indent}# {line}")


def _model_class(annotation: Any) -> type[BaseModel] | None:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    if get_origin(annotation) is not None:
        for arg in get_args(annotation):
            if isinstance(arg, type) and issubclass(arg, BaseModel):
                return arg
    return None


def _emit_section(
    model: type[BaseModel],
    values: dict[str, Any],
    path: str,
    indent: str,
    lines: list[str],
    overrides: dict[str, Any],
) -> None:
    for name, info in model.model_fields.items():
        dotted = f"{path}.{name}" if path else name
        comment = COMMENTS.get(dotted) or info.description
        if comment:
            _comment(lines, indent, comment)
        nested = _model_class(info.annotation)
        if nested is not None and isinstance(values.get(name), dict):
            lines.append(f"{indent}{name}:")
            _emit_section(nested, values[name], dotted, indent + "  ", lines, overrides)
            continue
        value = overrides.get(dotted, values.get(name))
        if value is None:
            example = EXAMPLES.get(dotted)
            lines.append(f"{indent}# {name}: {yaml_value(example)}")
        else:
            lines.append(f"{indent}{name}: {yaml_value(value)}")


def _auth_block(answers: InitAnswers) -> list[str]:
    lines = ["auth:"]
    _comment(
        lines,
        "  ",
        "Named identities: 'default' is used for normal requests; a second, "
        "ordinary user (e.g. user_b) enables cross-user BOLA checks, and one with 'role: admin' "
        "confirms what ordinary users must not be able to call. Types: none, "
        "bearer, basic, api_key, cookie, oauth2_client_credentials, login.",
    )
    if answers.auth == "bearer":
        lines += [
            "  identities:",
            "    default:",
            '      type: "bearer"',
            f"      token: {yaml_value('${' + answers.token_env + '}')}",
        ]
        if answers.second_user_env:
            lines += [
                "    user_b:",
                '      type: "bearer"',
                f"      token: {yaml_value('${' + answers.second_user_env + '}')}",
            ]
        else:
            lines += [
                "    # user_b:",
                '    #   type: "bearer"',
                '    #   token: "${API_TOKEN_USER_B}"',
            ]
    else:
        lines += [
            "  identities: {}",
            "  #   default:",
            '  #     type: "bearer"',
            '  #     token: "${API_TOKEN}"',
        ]
    return lines


def render_config(answers: InitAnswers) -> str:
    """The commented ``chaos-kitten.yaml`` for ``answers``."""
    defaults = ChaosKittenConfig.model_validate(
        {"target": {"base_url": "http://localhost"}}
    ).model_dump(mode="json")
    overrides: dict[str, Any] = {
        "target.base_url": answers.target,
        "target.spec": answers.spec,
        "scan.intensity": answers.intensity,
        "reporting.formats": list(answers.formats),
    }
    lines = [
        f"# yaml-language-server: $schema={SCHEMA_URL}",
        "#",
        f"# Chaos Kitten {__version__} configuration (schema version 1), written by",
        "# `chaos-kitten init`. Every key shows its default; delete what you do not need.",
        "#",
        "#   chaos-kitten scan --dry-run     # check the plan without sending anything",
        "#   chaos-kitten scan               # scan (flags override this file)",
        "#",
        "# Strings may reference environment variables: ${NAME} or ${NAME:-default}.",
        "# Unknown keys are errors, so typos fail loudly.",
        "# Only scan APIs you own or are explicitly authorised to test.",
        "",
    ]
    for name, info in ChaosKittenConfig.model_fields.items():
        comment = COMMENTS.get(name) or info.description
        if comment:
            _comment(lines, "", comment)
        if name == "version":
            lines.append("version: 1")
        elif name == "auth":
            lines += _auth_block(answers)
        else:
            model = _model_class(info.annotation)
            if model is None:  # pragma: no cover - every section is a model
                lines.append(f"{name}: {yaml_value(defaults.get(name))}")
                continue
            lines.append(f"{name}:")
            _emit_section(model, defaults[name], name, "  ", lines, overrides)
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


__all__ = [
    "COMMENTS",
    "EXAMPLES",
    "PLACEHOLDER_TARGET",
    "SCHEMA_URL",
    "InitAnswers",
    "render_config",
    "yaml_value",
]
