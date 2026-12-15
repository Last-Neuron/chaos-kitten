"""``chaos-kitten profiles``: list, show, validate and scaffold attack profiles."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Annotated, Any, get_args

import typer
from rich.table import Table
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.cli.ui import severity_text
from chaos_kitten.config.loader import DEFAULT_CONFIG_FILE, expand_env, load_config_dict
from chaos_kitten.exceptions import ConfigError, ProfileError
from chaos_kitten.models.common import Severity
from chaos_kitten.models.profile import AttackProfile, ProfileCategory
from chaos_kitten.profiles import load_profile_file, load_profiles, validate_profile_dir

app = typer.Typer(
    name="profiles",
    help="List, show, validate and create attack profiles.",
    no_args_is_help=True,
)

CATEGORIES: tuple[str, ...] = tuple(get_args(ProfileCategory))
PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")

DirOption = Annotated[
    list[Path] | None,
    typer.Option(
        "--dir",
        "-d",
        file_okay=False,
        help="Extra profile directory, loaded after the built-ins (repeatable).",
    ),
]

ConfigOption = Annotated[
    Path | None,
    typer.Option(
        "--config",
        "-c",
        dir_okay=False,
        help="Config file whose scan.profile_dirs are loaded too. "
        "Default: $CHAOS_KITTEN_CONFIG, else ./chaos-kitten.yaml when it exists.",
        show_default=False,
    ),
]


def all_profiles(extra_dirs: list[Path] | None = None) -> list[AttackProfile]:
    """Every profile (built-in, then ``extra_dirs``), enabled by default or not."""
    return load_profiles(
        extra_dirs=list(extra_dirs or []), include=CATEGORIES, strict=True
    )


def config_profile_dirs(path: Path) -> list[Path]:
    """``scan.profile_dirs`` of the config file at ``path`` (``${VAR}`` expanded).

    Only that key is read, so a config whose other values cannot be resolved
    here (for example an unset token variable) still works.
    """
    raw = load_config_dict(path)
    scan = raw.get("scan")
    value = scan.get("profile_dirs") if isinstance(scan, dict) else None
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(
            f"{path}: scan.profile_dirs must be a list of directory paths"
        )
    expanded = expand_env(value)
    return [Path(v) for v in expanded if str(v).strip()]


def scan_profile_dirs(
    state: CliState, config: Path | None, dirs: list[Path] | None
) -> list[Path]:
    """The directories a scan with this config would load, then ``--dir`` ones.

    An explicit ``--config`` must be readable; the implicit default config is
    skipped with a warning when it cannot be read.
    """
    implicit = config is None
    path = config or Path(os.environ.get("CHAOS_KITTEN_CONFIG") or DEFAULT_CONFIG_FILE)
    from_config: list[Path] = []
    if not implicit or path.is_file():
        try:
            from_config = config_profile_dirs(path)
        except ConfigError as exc:
            if not implicit:
                raise
            state.warn(f"ignoring scan.profile_dirs: {clean(exc.message, 300)}")
    seen: set[Path] = set()
    out: list[Path] = []
    for directory in [*from_config, *(dirs or [])]:
        key = directory.expanduser().resolve()
        if key not in seen:
            seen.add(key)
            out.append(directory.expanduser())
    return out


def profile_summary(profile: AttackProfile) -> dict[str, Any]:
    """The ``profiles list --json`` item for ``profile``."""
    return {
        "id": profile.id,
        "name": profile.name,
        "category": profile.category,
        "check": profile.check,
        "severity": profile.severity.value,
        "confidence": profile.confidence.value,
        "default_enabled": profile.default_enabled,
        "experimental": profile.experimental,
        "tags": list(profile.tags),
        "cwe": list(profile.cwe),
        "payloads": len(profile.payloads),
    }


@app.command("list")
@handle_errors
def list_profiles(
    ctx: typer.Context,
    category: Annotated[
        str | None,
        typer.Option(
            "--category", help=f"Only this category ({', '.join(CATEGORIES)})."
        ),
    ] = None,
    dirs: DirOption = None,
    config: ConfigOption = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print JSON instead of a table.")
    ] = False,
) -> None:
    """List the attack profiles a scan would load (built-in, scan.profile_dirs, --dir).

    'on' marks those a scan runs by default.
    """
    state = get_state(ctx)
    if category is not None and category not in CATEGORIES:
        raise UsageError(
            f"unknown category {category!r}",
            hint=f"Choose one of: {', '.join(CATEGORIES)}.",
        )
    profiles = all_profiles(scan_profile_dirs(state, config, dirs))
    if category is not None:
        profiles = [p for p in profiles if p.category == category]
    if as_json:
        typer.echo(json.dumps([profile_summary(p) for p in profiles], indent=2))
        return
    table = Table(
        title=f"{len(profiles)} attack profile(s)",
        title_justify="left",
        header_style="bold",
    )
    table.add_column("id", no_wrap=True)
    table.add_column("category", no_wrap=True)
    table.add_column("severity", no_wrap=True, min_width=8)
    table.add_column("default", no_wrap=True)
    table.add_column("name", overflow="fold", min_width=12)
    for profile in profiles:
        default = (
            Text("on", style="green")
            if profile.default_enabled
            else Text("off", style="dim")
        )
        name = clean(profile.name, 80, single_line=True)
        if profile.experimental:
            name += " (experimental)"
        table.add_row(
            clean(profile.id),
            profile.category,
            severity_text(profile.severity),
            default,
            name,
        )
    state.out.print(table)
    state.out.print(
        Text(
            "Select with --profile <id|category|tag>; 'off' profiles run only when selected.",
            style="dim",
        )
    )


@app.command("show")
@handle_errors
def show_profile(
    ctx: typer.Context,
    profile_id: Annotated[str, typer.Argument(metavar="ID", help="Profile id.")],
    dirs: DirOption = None,
    config: ConfigOption = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the full profile as JSON.")
    ] = False,
) -> None:
    """Show one profile, with its defaults filled in."""
    state = get_state(ctx)
    profiles = {p.id: p for p in all_profiles(scan_profile_dirs(state, config, dirs))}
    profile = profiles.get(profile_id.strip())
    if profile is None:
        close = [pid for pid in profiles if profile_id.strip().lower() in pid]
        hint = (
            f"Did you mean: {', '.join(close[:5])}?"
            if close
            else "List them with 'chaos-kitten profiles list'."
        )
        raise ProfileError(f"no profile with id {profile_id!r}", hint=hint)
    if as_json:
        typer.echo(
            json.dumps(profile.model_dump(mode="json"), indent=2, ensure_ascii=False)
        )
        return
    out = state.out
    out.print(
        Text.assemble(
            (clean(profile.name, 200, single_line=True), "bold"),
            "  ",
            (f"[{profile.id}]", "dim"),
        )
    )
    rows: list[tuple[str, Text | str]] = [
        ("category", profile.category),
        ("check", clean(profile.check)),
        ("severity", severity_text(profile.severity)),
        ("confidence", profile.confidence.value),
        (
            "default",
            "on" if profile.default_enabled else "off (runs only when selected)",
        ),
        ("cwe", ", ".join(profile.cwe) or "-"),
        ("owasp", clean(", ".join(profile.owasp), 300) or "-"),
        ("tags", clean(", ".join(profile.tags)) or "-"),
        (
            "locations",
            ", ".join(
                str(getattr(loc, "value", loc)) for loc in profile.targets.locations
            )
            or "any",
        ),
        ("methods", ", ".join(profile.targets.methods) or "any"),
        (
            "payloads",
            f"{len(profile.payloads)} ({sum(p.destructive for p in profile.payloads)} destructive)",
        ),
        (
            "matchers",
            f"{len(profile.matchers)} ({profile.matchers_condition})"
            if profile.matchers
            else "-",
        ),
    ]
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="dim", no_wrap=True)
    grid.add_column()
    for label, value in rows:
        grid.add_row(label, value)
    out.print(grid)
    out.print()
    out.print(Text("Description", style="bold"))
    out.print(Text(clean(profile.description.strip(), 4000)))
    out.print()
    out.print(Text("Remediation", style="bold"))
    out.print(Text(clean(profile.remediation.strip(), 4000)))
    if profile.references:
        out.print()
        out.print(Text("References", style="bold"))
        for ref in profile.references:
            out.print(Text(f"  {clean(ref, 300, single_line=True)}"))


def _display_file(base: Path, file: str) -> str:
    candidate = Path(file)
    if candidate.is_absolute() or len(candidate.parts) > 1 or base.is_file():
        return file
    return str(base / file)


@app.command("validate")
@handle_errors
def validate_profiles(
    ctx: typer.Context,
    paths: Annotated[
        list[Path],
        typer.Argument(
            metavar="PATH...", help="Profile files or directories to check."
        ),
    ],
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the issues as JSON.")
    ] = False,
) -> None:
    """Check profile files; exits 2 when any file has a problem (use it in CI)."""
    state = get_state(ctx)
    issues: list[dict[str, str | None]] = []
    checked = 0
    for path in paths:
        if path.is_dir():
            files = [
                p
                for p in path.iterdir()
                if p.is_file() and p.suffix in (".yaml", ".yml")
            ]
            checked += len(files)
            for issue in validate_profile_dir(path):
                issues.append(
                    {
                        "file": _display_file(path, issue.file),
                        "profile_id": issue.profile_id,
                        "field": issue.field,
                        "message": issue.message,
                    }
                )
        elif path.is_file():
            checked += 1
            try:
                load_profile_file(path)
            except ProfileError as exc:
                issues.append(
                    {
                        "file": str(path),
                        "profile_id": None,
                        "field": exc.hint,
                        "message": exc.message,
                    }
                )
        else:
            issues.append(
                {
                    "file": str(path),
                    "profile_id": None,
                    "field": None,
                    "message": "no such file or directory",
                }
            )
    if as_json:
        typer.echo(json.dumps({"checked": checked, "issues": issues}, indent=2))
    elif issues:
        table = Table(
            title=f"{len(issues)} problem(s)",
            title_justify="left",
            header_style="bold red",
        )
        table.add_column("file", overflow="fold")
        table.add_column("problem", overflow="fold")
        for item in issues:
            problem = Text(clean(item["message"] or "", 1000))
            if item["field"]:
                problem.append("\n" + clean(item["field"], 1000), style="yellow")
            table.add_row(clean(item["file"] or ""), problem)
        state.out.print(table)
    else:
        state.out.print(
            Text(f"All good: {checked} profile file(s) are valid.", style="green")
        )
    if issues:
        raise typer.Exit(int(ExitCode.USAGE))


_TEMPLATE = """\
# Attack profile scaffolded by `chaos-kitten profiles new`.
# Reference: docs/guides/writing-profiles.md
# Check it with: chaos-kitten profiles validate {directory}
schema_version: 2
id: {id}
name: {name}
category: {category}
# 'generic' uses the matchers below; a built-in check (sqli, xss, bola, ...)
# brings its own detection logic and uses this file for payloads and metadata.
check: generic
severity: {severity}
confidence: tentative
description: >-
  TODO: describe what this profile detects and why a match is evidence of it.
cwe: []
owasp: []
targets:
  locations: [query, body]
  json_types: [string]
  fields: []          # glob patterns of parameter names, e.g. ["*name*", "q"]
payloads:
  - value: "ck-{id}-probe'\\""
    description: TODO replace with a payload that triggers the behaviour.
matchers:
  # A word/regex match only counts when the baseline response does not match too.
  - type: regex
    part: body
    values:
      - "TODO-error-signature"
remediation: >-
  TODO: how to fix it.
references: []
tags: [custom]
# Payloads are sent to real systems: only name hosts you are allowed to
# (example.com, *.invalid or the target itself) and mark anything that writes
# or deletes data with destructive: true.
"""


@app.command("new")
@handle_errors
def new_profile(
    ctx: typer.Context,
    profile_id: Annotated[
        str, typer.Argument(metavar="ID", help="New profile id, e.g. ldap-injection.")
    ],
    directory: Annotated[
        Path,
        typer.Option("--dir", "-d", file_okay=False, help="Directory to write to."),
    ] = Path("profiles"),
    category: Annotated[
        str, typer.Option("--category", help="Profile category.")
    ] = "other",
    severity: Annotated[
        Severity,
        typer.Option("--severity", case_sensitive=False, help="Finding severity."),
    ] = Severity.MEDIUM,
    force: Annotated[
        bool, typer.Option("--force", help="Overwrite an existing file.")
    ] = False,
) -> None:
    """Write a valid profile skeleton to <dir>/<id>.yaml for you to fill in."""
    state = get_state(ctx)
    if not PROFILE_ID_RE.match(profile_id):
        raise UsageError(
            f"invalid profile id {profile_id!r}",
            hint="Use 2-64 lowercase letters, digits and dashes, starting with a letter or digit.",
        )
    if category not in CATEGORIES:
        raise UsageError(
            f"unknown category {category!r}",
            hint=f"Choose one of: {', '.join(CATEGORIES)}.",
        )
    path = directory / f"{profile_id}.yaml"
    if path.exists() and not force:
        raise ProfileError(
            f"{path} already exists", hint="Pass --force to overwrite it."
        )
    name = profile_id.replace("-", " ").title()
    text = _TEMPLATE.format(
        id=profile_id,
        name=json.dumps(name),
        category=category,
        severity=severity.value,
        directory=clean(str(directory), 200, single_line=True),
    )
    directory.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    load_profile_file(path)  # the skeleton must always be valid
    state.out.print(Text.assemble(("Wrote ", "green"), (clean(str(path)), "bold"), "."))
    state.out.print("Fill in the TODOs, then:")
    state.out.print(f"  chaos-kitten profiles validate {directory}")
    state.out.print(
        '  # add it to chaos-kitten.yaml: scan.profile_dirs: ["' + str(directory) + '"]'
    )
    state.out.print(f"  chaos-kitten scan --profile {profile_id} --dry-run")


__all__ = [
    "CATEGORIES",
    "all_profiles",
    "app",
    "config_profile_dirs",
    "profile_summary",
    "scan_profile_dirs",
]
