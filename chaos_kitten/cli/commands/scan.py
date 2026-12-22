"""``chaos-kitten scan``: scan an API.

Precedence of settings (lowest to highest): schema defaults, the config file,
environment variables (``CHAOS_KITTEN_TARGET`` …), command-line flags. Every
flag defaults to "not given", so it never silently overrides the file.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Annotated, Any, Final

import typer
from typer.core import TyperCommand

from chaos_kitten.cli import net
from chaos_kitten.cli.errors import handle_errors
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.options import (
    FailOn,
    Intensity,
    LLMProviderChoice,
    MinConfidence,
    ScanOptions,
    resolve_scan_config,
    summarize_sources,
)
from chaos_kitten.cli.runner import RunOptions, run_scan
from chaos_kitten.cli.state import LOG_LEVEL_ENV, CliState, configure_logging, get_state
from chaos_kitten.cli.summary import dumps_summary, error_summary
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.exceptions import ChaosKittenError, ScanError

#: Environment variables read by ``scan`` flags (also listed in the docs).
ENV_CONFIG = "CHAOS_KITTEN_CONFIG"
ENV_TARGET = "CHAOS_KITTEN_TARGET"
ENV_SPEC = "CHAOS_KITTEN_SPEC"
ENV_TOKEN = "CHAOS_KITTEN_TOKEN"
ENV_FAIL_ON = "CHAOS_KITTEN_FAIL_ON"

_TARGET_PANEL = "Target"
_TESTS_PANEL = "What to test"
_SAFETY_PANEL = "Safety and traffic"
_OUTPUT_PANEL = "Reports and output"
_AI_PANEL = "AI assistant"


def check_demo_lab(config: ChaosKittenConfig) -> None:
    """Fail fast (exit 2) with a helpful hint when the demo lab is not running."""
    base = config.target.base_url.rstrip("/")
    result = net.PROBE(f"{base}/api/health", timeout=3.0)
    if not result.ok:
        raise ScanError(
            f"The demo lab is not running at {base} ({result.describe()}).",
            hint="Start it in another terminal with 'chaos-kitten demo' "
            "(needs: pip install 'chaos-kitten[demo]'), then run this again.",
        )


def _quiet_logging(state: CliState) -> None:
    """In --quiet mode only errors are logged, unless -v or $CHAOS_KITTEN_LOG_LEVEL say otherwise."""
    if state.verbosity == 0 and not os.environ.get(LOG_LEVEL_ENV, "").strip():
        state.log_level = logging.ERROR
        configure_logging(logging.ERROR, state.err)


def _emit_json_error(message: str, exit_code: int, target: str | None) -> None:
    sys.stdout.write(
        dumps_summary(error_summary(message, exit_code=exit_code, target=target)) + "\n"
    )
    sys.stdout.flush()


#: Click's ``UsageError`` (typer may vendor click: found through a public subclass).
_CLICK_USAGE_ERROR: Final[type[Exception]] = next(
    c for c in typer.BadParameter.__mro__ if c.__name__ == "UsageError"
)


class JsonOutputCommand(TyperCommand):
    """A command whose command-line usage errors honour ``--json-output``.

    Click validates choices, ranges and unknown options before the command
    body runs, so :func:`execute_scan` cannot report those errors. With
    ``--json-output`` on the command line, the error is also printed as the
    usual JSON object (``status: "error"``, ``exit_code: 2``) on stdout;
    click's message on stderr and exit code 2 are unchanged.
    """

    json_flag: Final = "--json-output"

    def parse_args(self, ctx: Any, args: list[str]) -> list[str]:
        options = args[: args.index("--")] if "--" in args else args
        wants_json = self.json_flag in options
        try:
            return super().parse_args(ctx, args)
        except _CLICK_USAGE_ERROR as exc:
            if wants_json:
                describe = getattr(exc, "format_message", None)
                message = describe() if callable(describe) else str(exc)
                _emit_json_error(str(message), int(ExitCode.USAGE), None)
            raise


@handle_errors
def scan(
    ctx: typer.Context,
    config: Annotated[
        Path | None,
        typer.Option(
            "--config",
            "-c",
            metavar="FILE",
            envvar=ENV_CONFIG,
            dir_okay=False,
            help="Config file. Default: ./chaos-kitten.yaml when it exists.",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option(
            "--target",
            "-t",
            metavar="URL",
            envvar=ENV_TARGET,
            help="Base URL of the API to scan.",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    spec: Annotated[
        str | None,
        typer.Option(
            "--spec",
            "-s",
            metavar="SPEC",
            envvar=ENV_SPEC,
            help="OpenAPI, Postman or GraphQL spec: a file path or URL.",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    mcp: Annotated[
        list[str] | None,
        typer.Option(
            "--mcp",
            metavar="PATH",
            help="Streamable HTTP MCP endpoint to scan, a path such as /mcp or an "
            "in-scope URL (repeatable; works without --spec).",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    mcp_lock: Annotated[
        Path | None,
        typer.Option(
            "--mcp-lock",
            metavar="FILE",
            dir_okay=False,
            help="Report MCP tools that differ from this lock file "
            "(see 'chaos-kitten mcp-lock').",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option(
            "--header",
            "-H",
            metavar="NAME: VALUE",
            help='Extra header for every request, "Name: value" (repeatable).',
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            envvar=ENV_TOKEN,
            metavar="TOKEN",
            help="Bearer token for the default identity (replaces auth.identities.default). "
            "Prefer the environment variable over the command line.",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = None,
    demo: Annotated[
        bool,
        typer.Option(
            "--demo",
            help="Scan the local demo lab (start it first with 'chaos-kitten demo').",
            rich_help_panel=_TARGET_PANEL,
        ),
    ] = False,
    profile: Annotated[
        list[str] | None,
        typer.Option(
            "--profile",
            "-P",
            metavar="PROFILE",
            help="Profile id, category or tag to run (repeatable). Default: all enabled profiles.",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = None,
    exclude_profile: Annotated[
        list[str] | None,
        typer.Option(
            "--exclude-profile",
            metavar="PROFILE",
            help="Profile id, category or tag to skip (repeatable).",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = None,
    endpoint: Annotated[
        list[str] | None,
        typer.Option(
            "--endpoint",
            "-e",
            metavar="GLOB",
            help="Only scan endpoints matching this glob, e.g. 'GET /users/*' (repeatable).",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = None,
    intensity: Annotated[
        Intensity | None,
        typer.Option(
            "--intensity",
            case_sensitive=False,
            help="low, medium or high. Default: medium.",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = None,
    fuzz: Annotated[
        bool,
        typer.Option(
            "--fuzz",
            help="Schema-aware negative fuzzing.",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = False,
    fuzz_level: Annotated[
        int | None,
        typer.Option(
            "--fuzz-level",
            metavar="LEVEL",
            min=1,
            max=5,
            help="How many invalid inputs per field (1-5). Default: 3.",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = None,
    stateful: Annotated[
        bool,
        typer.Option(
            "--stateful",
            help="Multi-step state-machine tests.",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = False,
    race: Annotated[
        bool,
        typer.Option(
            "--race", help="Race-condition bursts.", rich_help_panel=_TESTS_PANEL
        ),
    ] = False,
    interactive: Annotated[
        bool,
        typer.Option(
            "--interactive",
            "-i",
            help="Ask before every request (send, skip, edit, all, quit).",
            rich_help_panel=_TESTS_PANEL,
        ),
    ] = False,
    allow_destructive: Annotated[
        bool,
        typer.Option(
            "--allow-destructive",
            help="Allow DELETE and data-modifying payloads. Never against production.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Plan and record every request without sending any.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = False,
    max_requests: Annotated[
        int | None,
        typer.Option(
            "--max-requests",
            metavar="N",
            min=1,
            help="Request budget. Default: 10000.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = None,
    rate_limit: Annotated[
        float | None,
        typer.Option(
            "--rate-limit",
            metavar="RPS",
            help="Requests per second per host. Default: 10.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option(
            "--concurrency",
            metavar="N",
            min=1,
            help="Requests in flight (overall and per host). Default: 5.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = None,
    proxy: Annotated[
        str | None,
        typer.Option(
            "--proxy",
            metavar="URL",
            help="Send traffic through this HTTP proxy, e.g. http://127.0.0.1:8080.",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = None,
    insecure: Annotated[
        bool,
        typer.Option(
            "--insecure",
            help="Do not verify TLS certificates (prefer executor.ca_bundle).",
            rich_help_panel=_SAFETY_PANEL,
        ),
    ] = False,
    report_format: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            "-f",
            metavar="FORMAT",
            help="Report format: html, json, sarif, junit, markdown, pdf (repeatable or "
            "comma-separated). Default: html and json.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            metavar="DIR",
            file_okay=False,
            help="Report directory. Default: ./chaos-kitten-reports.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            envvar=ENV_FAIL_ON,
            case_sensitive=False,
            help="Exit 1 when a finding is at or above this severity. Default: none.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    accepted: Annotated[
        Path | None,
        typer.Option(
            "--accepted",
            metavar="FILE",
            dir_okay=False,
            help="Accepted findings: reported, but not counted by --fail-on "
            "(see 'chaos-kitten accept').",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    min_confidence: Annotated[
        MinConfidence | None,
        typer.Option(
            "--min-confidence",
            case_sensitive=False,
            help="Drop findings below this confidence. Default: tentative.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    name: Annotated[
        str | None,
        typer.Option(
            "--name",
            metavar="NAME",
            help="Label for this scan in the history.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    data_dir: Annotated[
        Path | None,
        typer.Option(
            "--data-dir",
            metavar="DIR",
            file_okay=False,
            help="Scan history directory. Default: $CHAOS_KITTEN_HOME, else the "
            "platform user-data directory.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            "-q",
            help="No banner or progress; one summary line. For CI.",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json-output",
            help="Print a one-line JSON summary on stdout (everything else goes to stderr).",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = False,
    no_github_summary: Annotated[
        bool,
        typer.Option(
            "--no-github-summary",
            help="In GitHub Actions, do not append to the job summary (annotations are still printed).",
            rich_help_panel=_OUTPUT_PANEL,
        ),
    ] = False,
    goal: Annotated[
        str | None,
        typer.Option(
            "--goal",
            metavar="TEXT",
            help="What the AI assistant should focus on, in plain words.",
            rich_help_panel=_AI_PANEL,
        ),
    ] = None,
    llm_provider: Annotated[
        LLMProviderChoice | None,
        typer.Option(
            "--llm-provider",
            case_sensitive=False,
            help="AI assistant provider. Default: auto (whichever API key is set).",
            rich_help_panel=_AI_PANEL,
        ),
    ] = None,
    no_llm: Annotated[
        bool,
        typer.Option(
            "--no-llm", help="Turn the AI assistant off.", rich_help_panel=_AI_PANEL
        ),
    ] = False,
) -> None:
    """Scan an API for vulnerabilities and write reports.

    Settings come from the config file, then environment variables, then
    these flags (highest priority). Exit codes: 0 ok, 1 findings at or above
    --fail-on, 2 usage/config/spec/auth error, 3 incomplete scan, 130
    interrupted.
    """
    state = get_state(ctx)
    if quiet:
        _quiet_logging(state)
    opts = ScanOptions(
        config=config,
        target=target,
        spec=spec,
        mcp_endpoints=list(mcp or []),
        mcp_lock=mcp_lock,
        profiles=list(profile or []),
        exclude_profiles=list(exclude_profile or []),
        intensity=intensity,
        formats=list(report_format or []),
        output=output,
        fail_on=fail_on,
        accepted=accepted,
        min_confidence=min_confidence,
        allow_destructive=allow_destructive,
        dry_run=dry_run,
        max_requests=max_requests,
        rate_limit=rate_limit,
        concurrency=concurrency,
        proxy=proxy,
        insecure=insecure,
        headers=list(header or []),
        token=token,
        goal=goal,
        llm_provider=llm_provider,
        no_llm=no_llm,
        fuzz=fuzz,
        fuzz_level=fuzz_level,
        stateful=stateful,
        race=race,
        interactive=interactive,
        demo=demo,
        include_endpoints=list(endpoint or []),
    )
    run_options = RunOptions(
        quiet=quiet,
        json_output=json_output,
        github_summary=not no_github_summary,
        data_dir=data_dir,
        name=name,
    )
    execute_scan(state, opts, run_options)


def execute_scan(state: CliState, opts: ScanOptions, run_options: RunOptions) -> None:
    """Resolve the configuration, run the scan and exit with its code.

    With ``--json-output`` an error before or during the scan still prints a
    JSON object (``status: "error"``) on stdout, so CI wrappers always have
    something to parse.
    """
    target_hint = opts.target
    try:
        notes: list[str] = []
        try:
            config = resolve_scan_config(opts, notes=notes)
        except ChaosKittenError:
            for note in notes:  # e.g. "${API_TOKEN} is not set" explains the error
                state.warn(note)
            raise
        target_hint = config.target.base_url
        if state.verbosity > 0:
            state.info(f"configuration: {summarize_sources(opts)}")
        if opts.demo:
            check_demo_lab(config)
        run_options.notes = tuple(notes)
        outcome = run_scan(state, config, run_options)
    except ChaosKittenError as exc:
        if run_options.json_output:
            _emit_json_error(exc.message, exc.exit_code, target_hint)
        raise
    except KeyboardInterrupt:
        if run_options.json_output:
            _emit_json_error("interrupted", int(ExitCode.INTERRUPTED), target_hint)
        raise
    except Exception as exc:  # reported as an internal error by handle_errors
        if run_options.json_output:
            _emit_json_error(
                f"internal error: {type(exc).__name__}",
                int(ExitCode.INCOMPLETE),
                target_hint,
            )
        raise
    raise typer.Exit(int(outcome.exit_code))


__all__ = ["JsonOutputCommand", "check_demo_lab", "execute_scan", "scan"]
