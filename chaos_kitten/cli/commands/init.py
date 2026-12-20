"""``chaos-kitten init``: write a commented ``chaos-kitten.yaml``."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from pydantic import ValidationError
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.init_template import (
    PLACEHOLDER_TARGET,
    InitAnswers,
    render_config,
)
from chaos_kitten.cli.options import Intensity, is_url, normalize_formats
from chaos_kitten.cli.runner import stdin_is_interactive
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.config.loader import DEFAULT_CONFIG_FILE, format_validation_error
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import ChaosKittenError, ConfigError
from chaos_kitten.url_credentials import mask_url_credentials

_ENV_NAME_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_INTENSITIES = ("low", "medium", "high")


def check_target(url: str) -> str:
    """Validate a base URL the way the config does; returns it stripped."""
    value = url.strip()
    if not value:
        raise ConfigError("the target URL is empty")
    if "${" in value:  # an environment reference, validated when the scan runs
        return value
    try:
        ChaosKittenConfig.model_validate({"target": {"base_url": value}})
    except ValidationError as exc:
        raise ConfigError(
            f"invalid target URL {mask_url_credentials(value)!r}: "
            f"{format_validation_error(exc)}"
        ) from exc
    return value


def check_env_name(name: str) -> str:
    """An environment variable name (upper-case letters, digits, underscores)."""
    value = name.strip()
    if not value or value[0].isdigit() or not set(value) <= _ENV_NAME_CHARS:
        raise ConfigError(
            f"invalid environment variable name {name!r}",
            hint="Use upper-case letters, digits and underscores, e.g. API_TOKEN.",
        )
    return value


def _stand_ins(value: Any) -> Any:
    """Replace ``${VAR:-default}`` by its default and ``${VAR}`` by a stand-in."""
    if isinstance(value, str):
        return _ENV_REF.sub(
            lambda m: m.group(2) if m.group(2) is not None else "stand-in", value
        )
    if isinstance(value, dict):
        return {k: _stand_ins(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_stand_ins(v) for v in value]
    return value


def validate_rendered(text: str) -> ChaosKittenConfig:
    """Parse and validate the generated file, independent of the current environment.

    ``${VAR:-default}`` references use their default; other references get a
    stand-in value (a target URL that is only a reference is checked when the
    scan runs).
    """
    raw: Any = yaml.safe_load(text)
    if not isinstance(raw, dict):  # pragma: no cover - a template bug
        raise ConfigError("generated config is not a mapping")
    target = raw.get("target") or {}
    expanded = _stand_ins(raw)
    if isinstance(target, dict) and "${" in str(target.get("base_url", "")):
        resolved = str(expanded["target"]["base_url"])
        if not resolved.startswith(("http://", "https://")):
            expanded["target"]["base_url"] = "http://localhost:8080"
    try:
        return ChaosKittenConfig.model_validate(expanded)
    except ValidationError as exc:
        raise ConfigError(
            f"generated config is invalid: {format_validation_error(exc)}"
        ) from exc


def write_config_file(path: Path, text: str, *, force: bool) -> None:
    """Write ``text`` to ``path``: never clobbers without ``force``; atomic with it."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not force:
        try:
            with path.open("x", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
        except FileExistsError:
            raise ConfigError(
                f"{path} already exists",
                hint="Pass --force to overwrite it, or -c to write another file.",
            ) from None
        return
    if path.is_dir():
        raise ConfigError(f"{path} is a directory")
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _ask(prompt: str, *, default: str | None = None, check: Any = None) -> str:
    while True:
        value = str(
            typer.prompt(
                prompt, default=default, err=True, show_default=default is not None
            )
        )
        if check is None:
            return value.strip()
        try:
            return str(check(value))
        except ChaosKittenError as exc:
            typer.echo(f"  {clean(exc.message, 300, single_line=True)}", err=True)


def _ask_interactively(
    answers: InitAnswers, *, target_given: bool, spec_given: bool
) -> None:
    typer.echo("Answer a few questions (Enter keeps the default).", err=True)
    if not target_given:
        answers.target = _ask(
            "Base URL of the API to scan",
            default="http://localhost:8080",
            check=check_target,
        )
    if not spec_given:
        spec = _ask(
            "Spec file or URL (OpenAPI, Postman, GraphQL; empty to look for one)",
            default="",
        )
        answers.spec = spec or None
    use_token = typer.confirm(
        "Does the API need a bearer token?", default=True, err=True
    )
    if use_token:
        answers.auth = "bearer"
        answers.token_env = _ask(
            "Environment variable holding the token",
            default="API_TOKEN",
            check=check_env_name,
        )
        second = _ask(
            "Variable with a second user's token, for cross-user checks (empty to skip)",
            default="",
        )
        answers.second_user_env = check_env_name(second) if second else None
    answers.intensity = _ask(
        "Intensity (low, medium, high)", default="medium", check=check_intensity
    )


def check_intensity(value: str) -> str:
    choice = value.strip().lower()
    if choice not in _INTENSITIES:
        raise ConfigError(f"choose low, medium or high (not {value!r})")
    return choice


def _next_steps(state: CliState, path: Path, answers: InitAnswers) -> None:
    out = state.out
    out.print(Text.assemble(("Wrote ", "green"), (clean(str(path)), "bold"), "."))
    out.print("Next steps:")
    if answers.auth == "bearer":
        out.print(
            f"  export {answers.token_env}=...        # never put the token in the file"
        )
    if answers.target == PLACEHOLDER_TARGET:
        out.print("  export API_BASE_URL=https://staging.example.com")
    flag = (
        ""
        if path.name == DEFAULT_CONFIG_FILE and path.parent.resolve() == Path.cwd()
        else f" -c {path}"
    )
    out.print(f"  chaos-kitten scan{flag} --dry-run     # see what would be sent")
    out.print(
        f"  chaos-kitten scan{flag}               # scan; reports go to ./chaos-kitten-reports"
    )
    out.print("Only scan APIs you own or are explicitly allowed to test.", style="dim")


@handle_errors
def init(
    ctx: typer.Context,
    config: Annotated[
        Path,
        typer.Option("--config", "-c", dir_okay=False, help="File to write."),
    ] = Path(DEFAULT_CONFIG_FILE),
    target: Annotated[
        str | None, typer.Option("--target", "-t", help="Base URL of the API to scan.")
    ] = None,
    spec: Annotated[
        str | None,
        typer.Option(
            "--spec", "-s", help="Spec file or URL (OpenAPI, Postman, GraphQL)."
        ),
    ] = None,
    token_env: Annotated[
        str | None,
        typer.Option(
            "--token-env",
            help="Environment variable holding a bearer token (adds a 'default' identity).",
        ),
    ] = None,
    intensity: Annotated[
        Intensity | None,
        typer.Option("--intensity", case_sensitive=False, help="low, medium or high."),
    ] = None,
    report_format: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            "-f",
            help="Report formats (repeatable). Default: html and json.",
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes", "-y", help="Do not ask questions; use flags and defaults."
        ),
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing file.")
    ] = False,
) -> None:
    """Create a commented chaos-kitten.yaml (asks a few questions unless --yes)."""
    state = get_state(ctx)
    if config.exists() and not force:
        raise ConfigError(
            f"{config} already exists",
            hint="Pass --force to overwrite it, or -c to write another file.",
        )
    answers = InitAnswers()
    if target is not None:
        answers.target = check_target(target)
    if spec is not None:
        answers.spec = spec.strip() or None
    if token_env is not None:
        answers.auth = "bearer"
        answers.token_env = check_env_name(token_env)
    if intensity is not None:
        answers.intensity = intensity.value
    if report_format:
        answers.formats = normalize_formats(report_format)

    if not yes:
        if not stdin_is_interactive():
            raise UsageError(
                "init asks questions, but there is no terminal to answer them",
                hint="Pass --yes (with --target/--spec) to write the file non-interactively.",
            )
        _ask_interactively(
            answers, target_given=target is not None, spec_given=spec is not None
        )

    if answers.spec and not is_url(answers.spec) and "${" not in answers.spec:
        if not Path(answers.spec).expanduser().is_file():
            state.warn(
                f"spec {answers.spec} does not exist (yet); scans will fail until it does"
            )

    text = render_config(answers)
    validate_rendered(text)
    write_config_file(config, text, force=force)
    _next_steps(state, config, answers)


__all__ = [
    "check_env_name",
    "check_target",
    "init",
    "validate_rendered",
    "write_config_file",
]
