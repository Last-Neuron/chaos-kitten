"""``chaos-kitten smart-audit``: the audit, and a model that reads the files as well."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final
from urllib.parse import urlsplit

import typer
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.commands.audit import (
    DEFAULT_OUTPUT,
    Formats,
    JsonOutput,
    LowestConfidence,
    NoGithubSummary,
    Output,
    Quiet,
    Threshold,
    finish_audit,
)
from chaos_kitten.cli.commands.scan import emit_json_error
from chaos_kitten.cli.errors import UsageError, handle_errors
from chaos_kitten.cli.options import MinConfidence
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.config.schema import LLMConfig
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.models.scan import ScanResult, ScanStatus

if TYPE_CHECKING:
    from chaos_kitten.audit.runner import Project
    from chaos_kitten.audit.smart import Outcome, Plan
    from chaos_kitten.llm.base import LLMProvider

#: List prices in US dollars for a million tokens in and out, for the estimate. Only of
#: models whose price page was read for this version.
PRICES: Final = {
    "claude-opus-5-6": (4.0, 20.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-6": (2.0, 10.0),
    "claude-haiku-5-5": (0.1, 0.5),
}
PRICES_READ: Final = "December 2026"
#: How the estimate counts: characters in a token, and tokens of a request that are not
#: from files (the task) or that the model writes, thinking included.
_CHARS_PER_TOKEN: Final = 3.0
_TASK_TOKENS: Final = 1_900
_ANSWER_TOKENS: Final = 1_500
#: One reading may take minutes when the model thinks.
_TIMEOUT: Final = 300.0
_LISTED: Final = 12


class ReadWith(str, Enum):
    """Who reads the files."""

    claude_code = "claude-code"
    anthropic = "anthropic"
    openai = "openai"
    ollama = "ollama"


@dataclass(frozen=True)
class Reader:
    """A model that can be asked, and where that sends the files."""

    kind: ReadWith
    provider: LLMProvider
    model: str | None
    goes_to: str
    pays: str


def _model_name(value: str | None) -> str | None:
    from chaos_kitten.llm.claude_code import is_model_name

    if value is not None and not is_model_name(value):
        raise typer.BadParameter("not a model name")
    return value


def _claude_code(folder: Path, model: str | None) -> Reader | None:
    from chaos_kitten.llm.claude_code import ClaudeCodeProvider, find_claude

    program = find_claude(avoid=folder)
    if program is None:
        return None
    return Reader(
        ReadWith.claude_code,
        ClaudeCodeProvider(program, model=model, timeout=_TIMEOUT),
        model,
        "your Claude Code, which sends it to where you are signed in (as a rule Anthropic)",
        "it counts towards the limits of your Claude plan, or your API key pays",
    )


def _host(address: str) -> str:
    try:
        return urlsplit(address).hostname or "an unknown server"
    except ValueError:
        return "an unknown server"


def _with_key(kind: ReadWith, model: str | None, env: Mapping[str, str]) -> Reader:
    """A provider with the person's own key, or a local Ollama.

    Raises:
        UsageError: there is no key, or the ``ai`` extra is not installed.
    """
    from chaos_kitten.llm.factory import build_provider, resolve_llm

    variable = {
        ReadWith.anthropic: "ANTHROPIC_BASE_URL",
        ReadWith.openai: "OPENAI_BASE_URL",
    }.get(kind)
    address = env.get(variable, "").strip() if variable else ""
    config = LLMConfig(
        provider=kind.value,  # type: ignore[arg-type]
        model=model,
        base_url=address or None,
        timeout=_TIMEOUT,
    )
    found = resolve_llm(config, env=env)
    if found.provider is None:
        raise UsageError(
            f"no model to read with: {found.reason}",
            hint="Choose another one with --with, or run `chaos-kitten audit`, which "
            "needs no model.",
        )
    pays = "your API key pays"
    if kind is ReadWith.ollama:
        host = _host(found.base_url or "http://localhost")
        local = host in ("localhost", "127.0.0.1", "::1")
        goes_to = f"Ollama on {'this computer' if local else host}"
        pays = "nothing to pay" if local else f"whoever runs {host} pays"
    else:
        company = {"anthropic": "Anthropic", "openai": "OpenAI"}[kind.value]
        goes_to = f"{_host(address)} ({variable})" if address else company
    try:
        # A failed request is repeated by whoever counts the requests, not by the client.
        provider = build_provider(found, config, effort="medium", max_retries=0)
    except ImportError as exc:
        raise UsageError(
            "no model to read with: a package could not be imported",
            hint="Install it with: pip install 'chaos-kitten[ai]'",
        ) from exc
    return Reader(kind, provider, found.model, goes_to, pays)


def choose_reader(
    wish: ReadWith | None,
    model: str | None,
    folder: Path,
    env: Mapping[str, str] | None = None,
) -> Reader:
    """The reader that was asked for, else Claude Code, else whichever key there is.

    Raises:
        UsageError: there is none.
    """
    env = os.environ if env is None else env
    if wish in (None, ReadWith.claude_code):
        reader = _claude_code(folder, model)
        if reader is not None:
            return reader
        if wish is not None:
            raise UsageError(
                "Claude Code was not found on the PATH, outside the folder to check",
                hint="Install it, or choose another reader with --with.",
            )
    if wish is not None:
        return _with_key(wish, model, env)
    for kind, names in (
        (ReadWith.anthropic, ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN")),
        (ReadWith.openai, ("OPENAI_API_KEY",)),
    ):
        if any(env.get(name, "").strip() for name in names):
            return _with_key(kind, model, env)
    raise UsageError(
        "there is no model to read with",
        hint="Install Claude Code, or set ANTHROPIC_API_KEY or OPENAI_API_KEY, or use a "
        "local model with --with ollama. `chaos-kitten audit` needs no model.",
    )


def _dollars(tokens_in: float, tokens_out: float, model: str | None) -> float | None:
    price = PRICES.get(model or "")
    if price is None:
        return None
    return (tokens_in * price[0] + tokens_out * price[1]) / 1_000_000


def _money(value: float) -> str:
    return "less than $0.01" if value < 0.01 else f"${value:.2f}"


def estimate(plan: Plan, reader: Reader) -> str:
    """What the run may cost, in words. A rough guess, and it says so."""
    readings = len(plan.batches)
    tokens = plan.size / _CHARS_PER_TOKEN + readings * _TASK_TOKENS
    text = f"about {round(tokens, -3) or 1_000:,.0f} tokens to read"
    model = reader.model
    if reader.kind is ReadWith.ollama:
        return f"{text}; {reader.pays}"
    guess = _dollars(tokens, readings * _ANSWER_TOKENS, model or "claude-opus-5-5")
    if guess is None:
        return f"{text}, and up to three times that with second opinions; {reader.pays}"
    at = model or "Claude Opus 5.5, if that is your model,"
    return (
        f"{text}. Roughly {_money(guess)} to {_money(guess * 3)} at the list price of {at} "
        f"in {PRICES_READ}; {reader.pays}"
    )


def show_plan(
    state: CliState,
    plan: Plan,
    reader: Reader,
    place: Path,
    data: list[str],
    *,
    all_files: bool,
) -> None:
    """Print what would be sent, where, and what it may cost (on stderr).

    ``place`` is where the files are, and ``data`` the pictures and tables among them.
    """

    def line(label: str, text: str) -> None:
        state.err.print(
            Text.assemble((f"{label:<9}", "dim"), clean(text, single_line=True)),
            soft_wrap=True,
        )

    files = plan.files
    model = f", model {reader.model}" if reader.model else ""
    state.err.print(
        Text(f"A model would read {len(files)} agent file(s):", style="bold")
    )
    shown = list(files.items()) if all_files else list(files.items())[:_LISTED]
    for path, size in shown:
        line("", f"{path}  ({size:,} characters)")
    if len(files) > len(shown):
        line("", f"and {len(files) - len(shown)} more (--dry-run lists all)")
    line("from", str(place))
    line("to", reader.goes_to + model)
    line(
        "sent",
        "the text of these files and their paths. Masked: "
        f"{plan.masked} value(s) that look like credentials",
    )
    if data:
        names = ", ".join(data if all_files else data[:3])
        more = "" if all_files or len(data) <= 3 else ", ..."
        line("not sent", f"{len(data)} picture(s) or other data: {names}{more}")
    line(
        "requests",
        f"{len(plan.batches)} to read, and two more for each of them that marks a "
        f"passage: at most {plan.max_requests}",
    )
    line("cost", estimate(plan, reader))
    if plan.left_out:
        left = len({p for batch in plan.left_out for p in batch.paths})
        line(
            "left out",
            f"{left} file(s). Raise --max-requests to "
            f"{plan.max_requests + 3 * len(plan.left_out)} to read all",
        )


def _show_text(state: CliState, plan: Plan) -> None:
    from chaos_kitten.audit.smart import read_request
    from chaos_kitten.audit.smart_prompts import (
        JUDGE_SYSTEM,
        NEUTRAL,
        READ_SYSTEM,
        SKEPTIC,
    )

    texts = [("sent with every reading", READ_SYSTEM)]
    texts += [
        (f"reading {number}", read_request(batch)[0])
        for number, batch in enumerate(plan.batches, 1)
    ]
    again = "The files of the reading, the marked passages, and a note on each of them."
    texts += [
        ("sent with every second opinion", JUDGE_SYSTEM),
        ("one second opinion, if a passage is marked", f"{SKEPTIC}\n{again}"),
        (
            "the other one",
            f"{NEUTRAL}\n{again.replace(', and a note on each of them', '')}",
        ),
    ]
    for title, text in texts:
        state.out.print(Text(f"===== {title} ====="), soft_wrap=True)
        state.out.print(Text(clean(text)), soft_wrap=True)


def _agreed(state: CliState, wish: ReadWith | None, *, yes: bool) -> bool:
    from chaos_kitten.cli.runner import stdin_is_interactive

    if yes:
        if wish is None:
            raise UsageError(
                "--yes needs --with, so that it is clear who gets the files",
                hint="For example: --with claude-code --yes",
            )
        return True
    if not stdin_is_interactive():
        raise UsageError(
            "nothing was sent: nobody is there to agree",
            hint="Look at it with --dry-run, then pass --with READER --yes.",
        )
    if typer.confirm("Send them?", default=False, err=True):
        return True
    state.out.print(
        "Nothing was sent. `chaos-kitten audit` checks the files without a model."
    )
    return False


def _tell_usage(state: CliState, reader: Reader, outcome: Outcome) -> None:
    usage = getattr(reader.provider, "usage", None)
    model = reader.provider.model or "the model"
    text = f"{outcome.requests} request(s) to {model}"
    if usage is not None and (usage.input_tokens or usage.output_tokens):
        text += (
            f": {usage.input_tokens:,} tokens in, {usage.output_tokens:,} tokens out"
        )
        cost = usage.cost_usd
        if cost is not None:
            text += f", {_money(cost)} at API prices by Claude Code's own estimate"
        else:
            cost = _dollars(usage.input_tokens, usage.output_tokens, reader.model)
            if cost is not None:
                text += f", about {_money(cost)}"
    state.info(text + ".")
    marked = len(outcome.hits) + len(outcome.cleared)
    if marked:
        state.info(
            f"{marked} passage(s) were marked, and {len(outcome.hits)} of them stood up "
            "to two second opinions."
        )
    if state.verbosity:
        for place in outcome.cleared:
            state.info(f"marked, then cleared: {place}")


def _run(
    state: CliState, project: Project, plan: Plan, reader: Reader, not_read: list[str]
) -> ScanResult:
    from chaos_kitten.audit.smart import RULE, read_plan

    def progress(done: int, total: int) -> None:
        if total > 1:
            state.info(f"read {done} of {total}")

    outcome = asyncio.run(read_plan(reader.provider, plan, progress))
    missing = [*not_read, *outcome.missing]
    result = project.audit(extra=outcome.hits, missing=missing)
    result.stats.requests_sent = outcome.requests
    for finding in result.findings:
        if finding.rule_id == RULE:
            finding.tags = [
                "ai-opinion" if tag == "static" else tag for tag in finding.tags
            ]
    if missing:
        result.status = ScanStatus.INCOMPLETE
    _tell_usage(state, reader, outcome)
    return result


@handle_errors
def smart_audit(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(
            metavar="PATH",
            exists=True,
            readable=True,
            help="Project folder, or one file such as a downloaded SKILL.md.",
        ),
    ] = Path("."),
    read_with: Annotated[
        ReadWith | None,
        typer.Option(
            "--with",
            case_sensitive=False,
            help="Who reads: the Claude Code on this computer, a model of Anthropic or "
            "OpenAI with your API key, or a local Ollama. Default: Claude Code if it is "
            "installed, else the key that is set.",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            metavar="NAME",
            callback=_model_name,
            help="Default: the one set in Claude Code, or the provider's default.",
        ),
    ] = None,
    yes: Annotated[
        bool,
        typer.Option(
            "--yes", "-y", help="Send without asking. Needs --with. For scripts and CI."
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Show what would be sent, and send nothing."),
    ] = False,
    show_text: Annotated[
        bool,
        typer.Option(
            "--show-text",
            help="With --dry-run: print the text of the requests.",
        ),
    ] = False,
    max_requests: Annotated[
        int,
        typer.Option(
            "--max-requests",
            min=3,
            max=3000,
            help="Never send more than this. One request holds about 48,000 characters.",
        ),
    ] = 60,
    parallel: Annotated[
        int,
        typer.Option(
            "--parallel",
            min=1,
            max=8,
            help="Requests at the same time. 1 saves memory.",
        ),
    ] = 2,
    report_format: Formats = None,
    output: Output = DEFAULT_OUTPUT,
    fail_on: Threshold = None,
    min_confidence: LowestConfidence = MinConfidence.tentative,
    quiet: Quiet = False,
    json_output: JsonOutput = False,
    no_github_summary: NoGithubSummary = False,
) -> None:
    """The audit, plus an AI model that reads the files for what no pattern can see.

    Sends your agent files to the model you choose, after showing you what goes where and
    what it may cost. The model only adds findings, and each one is its opinion, twice
    checked and still sometimes wrong. `audit` stays offline and free. Exit codes: 0 ok, 1
    findings at or above --fail-on, 2 usage error, 3 the model did not read everything.
    """
    from chaos_kitten.audit.runner import read_project
    from chaos_kitten.audit.smart import BATCH, SMALL_BATCH, make_plan
    from chaos_kitten.audit.smart_files import more_files

    state = get_state(ctx)

    def run() -> ScanResult:
        if path.is_symlink() and not path.is_dir():
            # A project can bring a link named SKILL.md that leads to a private file.
            raise UsageError(
                f"{path} is a link to {path.resolve()}, so nothing was sent",
                hint="Name that file itself if you want a model to read it.",
            )
        project = read_project(path)
        reader = choose_reader(read_with, model, path if path.is_dir() else path.parent)
        more = more_files(project)
        plan = make_plan(
            [*project.files, *more.files],
            limit=SMALL_BATCH if reader.kind is ReadWith.ollama else BATCH,
            max_requests=max_requests,
            parallel=parallel,
        )
        if not plan.batches:
            state.info("There is no agent file to read, so nothing was sent.")
            result = project.audit(missing=more.missing)
            if more.missing:
                result.status = ScanStatus.INCOMPLETE
            return result
        show_plan(state, plan, reader, path.resolve(), more.data, all_files=dry_run)
        if dry_run:
            if show_text:
                _show_text(state, plan)
            state.info("Dry run: nothing was sent.")
            raise typer.Exit(0)
        if not _agreed(state, read_with, yes=yes):
            raise typer.Exit(0)
        return _run(state, project, plan, reader, more.missing)

    def run_or_say_why() -> ScanResult:
        try:
            return run()
        except ChaosKittenError as exc:
            if json_output:
                emit_json_error(exc.message, exc.exit_code, None)
            raise

    finish_audit(
        ctx,
        run_or_say_why,
        report_format=report_format,
        output=output,
        fail_on=fail_on,
        min_confidence=min_confidence,
        quiet=quiet,
        json_output=json_output,
        github_summary=not no_github_summary,
    )


__all__ = ["PRICES", "ReadWith", "Reader", "choose_reader", "estimate", "smart_audit"]
