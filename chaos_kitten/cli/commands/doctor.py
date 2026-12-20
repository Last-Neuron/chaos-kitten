"""``chaos-kitten doctor``: check the installation and environment.

Exit code ``0`` unless the core install is broken (a core dependency or the
built-in profiles fail to import), then ``2``. Missing extras, an unusable
LLM or an unreachable target are reported but never fail the command.
"""

from __future__ import annotations

import importlib
import importlib.metadata
import json
import os
import platform
import sys
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Annotated, Any, Final, Literal

import typer
from rich.table import Table
from rich.text import Text

from chaos_kitten._version import __version__
from chaos_kitten.cli import net
from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.state import get_state
from chaos_kitten.url_credentials import mask_url_credentials

Status = Literal["ok", "info", "warn", "fail", "skip"]

#: (distribution, import name) of every core dependency.
CORE_DEPENDENCIES: Final = (
    ("httpx", "httpx"),
    ("pydantic", "pydantic"),
    ("pyyaml", "yaml"),
    ("typer", "typer"),
    ("rich", "rich"),
    ("jinja2", "jinja2"),
    ("platformdirs", "platformdirs"),
    ("graphql-core", "graphql"),
    ("fastapi", "fastapi"),
    ("uvicorn", "uvicorn"),
)

#: extra -> (what it adds, distributions/modules it needs).
EXTRAS: Final = {
    "ai": ("LLM assistant", (("anthropic", "anthropic"), ("openai", "openai"))),
    "mfa": ("TOTP codes for login flows", (("pyotp", "pyotp"),)),
    "pdf": ("PDF reports", (("weasyprint", "weasyprint"),)),
    "demo": ("the demo lab", (("flask", "flask"),)),
    # mcp.server.mcpserver exists from SDK 2.x on (1.x is reported as missing).
    "mcp": (
        "the MCP server for coding agents (chaos-kitten mcp)",
        (("mcp", "mcp.server.mcpserver"),),
    ),
}

_STATUS_STYLE: Final = {
    "ok": "green",
    "info": "cyan",
    "warn": "yellow",
    "fail": "bold red",
    "skip": "dim",
}
_STATUS_LABEL: Final = {
    "ok": "ok",
    "info": "info",
    "warn": "warn",
    "fail": "FAIL",
    "skip": "skip",
}


@dataclass
class Check:
    """One line of the doctor report."""

    group: str
    name: str
    status: Status
    detail: str


def import_version(distribution: str, module: str) -> str:
    """Import ``module`` and return the installed version of ``distribution``.

    Raises:
        ImportError: the module cannot be imported.
    """
    importlib.import_module(module)
    try:
        return importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        return "unknown version"


#: Replaced by tests to simulate missing packages.
IMPORT_VERSION: Callable[[str, str], str] = import_version


def _try_import(distribution: str, module: str) -> tuple[bool, str]:
    try:
        return True, IMPORT_VERSION(distribution, module)
    except Exception as exc:  # ImportError, or a broken package raising anything
        return False, f"{type(exc).__name__}: {clean(exc, 200, single_line=True)}"


def check_python() -> Check:
    version = platform.python_version()
    ok = sys.version_info >= (3, 10)
    return Check(
        "install", "python", "ok" if ok else "fail", f"{version} ({sys.executable})"
    )


def check_core_dependencies() -> list[Check]:
    out: list[Check] = []
    for distribution, module in CORE_DEPENDENCIES:
        ok, detail = _try_import(distribution, module)
        if ok:
            out.append(Check("core", distribution, "ok", detail))
        else:
            out.append(
                Check(
                    "core",
                    distribution,
                    "fail",
                    f"{detail}; reinstall: pip install --force-reinstall chaos-kitten",
                )
            )
    return out


def check_profiles() -> Check:
    try:
        from chaos_kitten.profiles import load_profiles

        profiles = load_profiles()
    except Exception as exc:
        return Check(
            "core", "built-in profiles", "fail", clean(exc, 300, single_line=True)
        )
    return Check(
        "core", "built-in profiles", "ok", f"{len(profiles)} enabled by default"
    )


def check_extras() -> list[Check]:
    out: list[Check] = []
    for extra, (feature, packages) in EXTRAS.items():
        versions: list[str] = []
        missing: list[str] = []
        for distribution, module in packages:
            ok, detail = _try_import(distribution, module)
            (versions if ok else missing).append(
                f"{distribution} {detail}" if ok else distribution
            )
        if extra == "pdf" and not missing:
            from chaos_kitten.reporting import pdf_available

            if not pdf_available():
                missing.append(
                    "weasyprint (installed, but its system libraries, e.g. Pango, are missing)"
                )
        if missing:
            out.append(
                Check(
                    "extras",
                    extra,
                    "info",
                    f"not installed ({', '.join(missing)}): needed for {feature}; "
                    f"pip install 'chaos-kitten[{extra}]'",
                )
            )
        else:
            out.append(Check("extras", extra, "ok", ", ".join(versions)))
    return out


def _llm_config() -> Any:
    """The ``llm`` section of the config file in use, else the defaults."""
    from chaos_kitten.config.loader import DEFAULT_CONFIG_FILE, load_config
    from chaos_kitten.config.schema import LLMConfig

    path = os.environ.get("CHAOS_KITTEN_CONFIG") or (
        DEFAULT_CONFIG_FILE if Path(DEFAULT_CONFIG_FILE).is_file() else None
    )
    if path:
        try:
            return load_config(path).llm
        except Exception:  # an invalid config is not doctor's business
            pass
    return LLMConfig()


def check_llm() -> Check:
    try:
        from chaos_kitten.llm import describe_llm_status

        status = describe_llm_status(_llm_config())
    except Exception as exc:
        return Check(
            "features",
            "llm assistant",
            "warn",
            f"could not check: {clean(exc, 200, single_line=True)}",
        )
    if status["available"]:
        return Check(
            "features",
            "llm assistant",
            "ok",
            f"{status['provider']} ({status['model']})",
        )
    return Check(
        "features",
        "llm assistant",
        "info",
        f"off: {clean(status['reason'] or 'not configured', 300, single_line=True)} (optional)",
    )


def check_data_dir(override: Path | None) -> Check:
    try:
        from chaos_kitten.engine.paths import data_dir

        root = data_dir(override)
    except Exception as exc:
        return Check(
            "features",
            "data directory",
            "warn",
            f"cannot resolve: {clean(exc, 200, single_line=True)}",
        )
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, probe_path = tempfile.mkstemp(dir=root, prefix=".doctor-", suffix=".tmp")
        os.close(fd)
        os.unlink(probe_path)
    except OSError as exc:
        return Check(
            "features",
            "data directory",
            "warn",
            f"{root} is not writable ({exc.strerror or exc}); set CHAOS_KITTEN_HOME or --data-dir",
        )
    return Check("features", "data directory", "ok", f"{root} (writable)")


def check_dashboard() -> Check:
    index = Path(__file__).resolve().parents[2] / "server" / "static" / "index.html"
    if index.is_file():
        return Check("features", "dashboard", "ok", "bundled (chaos-kitten serve)")
    return Check(
        "features",
        "dashboard",
        "info",
        "web bundle not built (source checkout?): 'make dashboard'; the API still works",
    )


def check_target(target: str, *, insecure: bool = False) -> Check:
    result = net.PROBE(target, timeout=5.0, verify=not insecure)
    shown = mask_url_credentials(target)
    detail = mask_url_credentials(result.describe())
    if result.ok:
        return Check("network", "target", "ok", f"{shown}: {detail}")
    return Check("network", "target", "warn", f"{shown}: {detail}")


def check_demo_lab() -> Check:
    from chaos_kitten.demo import DEMO_BASE_URL

    result = net.PROBE(f"{DEMO_BASE_URL}/api/health", timeout=1.0)
    if result.ok:
        return Check("network", "demo lab", "ok", f"running at {DEMO_BASE_URL}")
    return Check(
        "network",
        "demo lab",
        "info",
        f"not running at {DEMO_BASE_URL} (start it with 'chaos-kitten demo')",
    )


def run_checks(
    *, data_dir: Path | None, target: str | None, network: bool, insecure: bool = False
) -> list[Check]:
    """Every check, in display order."""
    checks = [
        check_python(),
        Check(
            "install",
            "chaos-kitten",
            "ok",
            f"{__version__} ({Path(__file__).resolve().parents[2]})",
        ),
        *check_core_dependencies(),
        check_profiles(),
        *check_extras(),
        check_llm(),
        check_data_dir(data_dir),
        check_dashboard(),
    ]
    if not network:
        checks.append(
            Check("network", "reachability", "skip", "skipped (--no-network)")
        )
    else:
        if target:
            checks.append(check_target(target, insecure=insecure))
        checks.append(check_demo_lab())
    return checks


def doctor_exit_code(checks: list[Check]) -> int:
    return (
        int(ExitCode.USAGE)
        if any(c.status == "fail" for c in checks)
        else int(ExitCode.OK)
    )


@handle_errors
def doctor(
    ctx: typer.Context,
    target: Annotated[
        str | None,
        typer.Option(
            "--target", "-t", help="Also check that this URL answers (one GET request)."
        ),
    ] = None,
    no_network: Annotated[
        bool, typer.Option("--no-network", help="Skip every network check.")
    ] = False,
    insecure: Annotated[
        bool,
        typer.Option("--insecure", help="Do not verify TLS certificates for --target."),
    ] = False,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", file_okay=False, help="Data directory to check."),
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the report as JSON.")
    ] = False,
) -> None:
    """Check the installation: Python, dependencies, extras, LLM, data directory, network."""
    state = get_state(ctx)
    checks = run_checks(
        data_dir=data_dir, target=target, network=not no_network, insecure=insecure
    )
    code = doctor_exit_code(checks)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "ok": code == 0,
                    "exit_code": code,
                    "version": __version__,
                    "python": platform.python_version(),
                    "platform": platform.platform(),
                    "checks": [asdict(c) for c in checks],
                },
                indent=2,
            )
        )
        raise typer.Exit(code)
    table = Table(
        title=f"Chaos Kitten {__version__} doctor",
        title_justify="left",
        header_style="bold",
    )
    table.add_column("check", no_wrap=True)
    table.add_column("status", no_wrap=True)
    table.add_column("detail", overflow="fold")
    group = None
    for check in checks:
        label = check.name if check.group == group else f"{check.group}: {check.name}"
        group = check.group
        table.add_row(
            clean(label),
            Text(_STATUS_LABEL[check.status], style=_STATUS_STYLE[check.status]),
            Text(clean(check.detail, 600)),
        )
    state.out.print(table)
    if code == 0:
        state.out.print(
            Text(
                "=^..^= All core checks passed. Happy (authorised) hunting.",
                style="green",
            )
        )
    else:
        state.out.print(
            Text(
                "The core install is broken: reinstall chaos-kitten.", style="bold red"
            )
        )
    raise typer.Exit(code)


__all__ = [
    "CORE_DEPENDENCIES",
    "EXTRAS",
    "IMPORT_VERSION",
    "Check",
    "doctor",
    "doctor_exit_code",
    "import_version",
    "run_checks",
]
