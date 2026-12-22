"""Run one scan for the CLI: preflight, engine, progress, reports, CI output, exit code.

:func:`run_scan` is shared by ``chaos-kitten scan`` and ``chaos-kitten diff
--scan``. The engine is created through an *engine factory* (by default
:class:`~chaos_kitten.engine.ScanEngine`), which tests replace with a fake.

Interruptions: the first Ctrl+C (``SIGINT``), ``SIGTERM`` (``docker stop``,
Kubernetes, ``timeout``, a cancelled CI job) or ``SIGHUP`` asks the engine to
cancel; it stops sending, keeps everything found so far and returns a
``CANCELLED`` result, whose reports and ``--json-output`` summary are still
written (exit code 130). A second signal abandons the scan immediately. The
handlers exist only while the scan runs; Windows has no asyncio signal
handlers, so only Ctrl+C (``KeyboardInterrupt``) is handled there.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Protocol

from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.errors import UsageError
from chaos_kitten.cli.exit_codes import ExitCode, scan_exit_code
from chaos_kitten.cli.github import (
    append_step_summary,
    emit_annotations,
    is_github_actions,
    unguarded,
)
from chaos_kitten.cli.interactive import InteractiveInterceptor
from chaos_kitten.cli.options import (
    config_warnings,
    local_spec_path,
    preflight,
    prepare_output_dir,
)
from chaos_kitten.cli.progress import ScanProgress, choose_mode
from chaos_kitten.cli.state import CliState
from chaos_kitten.cli.summary import (
    dumps_summary,
    json_summary,
    quiet_line,
    render_summary,
)
from chaos_kitten.cli.ui import print_banner
from chaos_kitten.config.schema import ChaosKittenConfig
from chaos_kitten.models.common import Severity
from chaos_kitten.models.profile import AttackProfile
from chaos_kitten.models.scan import ScanResult

if TYPE_CHECKING:
    from chaos_kitten.accepted import AcceptedFinding
    from chaos_kitten.engine import RunStore

logger = logging.getLogger(__name__)

#: Stable report file names (``<output>/chaos-kitten-report.<ext>``): a CI contract.
REPORT_BASENAME: Final = "chaos-kitten-report"
#: Signals that interrupt a scan gracefully (where the platform has them).
INTERRUPT_SIGNALS: Final = tuple(
    getattr(signal, name)
    for name in ("SIGINT", "SIGTERM", "SIGHUP")
    if hasattr(signal, name)
)
_MAX_SPEC_TEXT: Final = 10 * 1024 * 1024


class EngineLike(Protocol):
    """What the CLI needs from a scan engine (``ScanEngine`` or a test fake)."""

    scan_id: str

    async def run(self) -> ScanResult: ...

    def cancel(self) -> None: ...


#: ``factory(config, *, store, events, llm, interceptor, profiles, name)``
EngineFactory = Callable[..., EngineLike]


def default_engine_factory(config: ChaosKittenConfig, **kwargs: Any) -> EngineLike:
    from chaos_kitten.engine import ScanEngine

    return ScanEngine(config, **kwargs)


#: Replaced by tests (``monkeypatch.setattr(runner, "ENGINE_FACTORY", fake)``).
ENGINE_FACTORY: EngineFactory = default_engine_factory


def stdin_is_interactive() -> bool:
    """Whether prompts can be answered (patched in tests)."""
    try:
        return sys.stdin.isatty()
    except (AttributeError, ValueError):
        return False


@dataclass
class RunOptions:
    """How the scan is presented (not what it does: that is the config)."""

    quiet: bool = False
    json_output: bool = False
    github_summary: bool = True
    data_dir: Path | None = None
    name: str | None = None
    notes: tuple[str, ...] = ()
    banner: bool = True
    #: With ``json_output``, write the summary line to stdout (``diff --scan
    #: --json`` embeds it in its own object instead).
    print_json: bool = True


@dataclass
class ScanOutcome:
    result: ScanResult
    exit_code: ExitCode
    reports: dict[str, Path]
    summary: dict[str, Any]


def read_spec_text(source: str | Path | None) -> str | None:
    """The text of a local spec file (for SARIF/annotation line numbers), else ``None``."""
    if source is None:
        return None
    path = Path(source).expanduser()
    try:
        if not path.is_file() or path.stat().st_size > _MAX_SPEC_TEXT:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def write_result_reports(
    result: ScanResult,
    output_dir: Path,
    formats: list[str],
    *,
    include_poc: bool = True,
    include_exchanges: bool = True,
    min_confidence: str | None = None,
    junit_fail_on: Severity | None = None,
    spec_text: str | None = None,
    basename: str = REPORT_BASENAME,
) -> dict[str, Path]:
    """``reporting.write_reports`` with the CLI's stable base name."""
    from chaos_kitten.reporting import write_reports

    return write_reports(
        result,
        output_dir,
        formats,
        basename=basename,
        include_poc=include_poc,
        include_exchanges=include_exchanges,
        min_confidence=min_confidence,
        spec_text=spec_text,
        junit_fail_on=junit_fail_on or Severity.LOW,
    )


class ScanRunner:
    """One CLI scan (see :func:`run_scan`)."""

    def __init__(
        self,
        state: CliState,
        config: ChaosKittenConfig,
        options: RunOptions,
        *,
        engine_factory: EngineFactory | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.state = state
        self.config = config
        self.options = options
        self.engine_factory = engine_factory or ENGINE_FACTORY
        self.env = env
        self.interrupted = False
        self.engine: EngineLike | None = None

    # ------------------------------------------------------------- console

    @property
    def human(self) -> Any:
        """Console for the end summary: stderr with --json-output, else stdout."""
        return self.state.err if self.options.json_output else self.state.out

    # --------------------------------------------------------------- steps

    def prepare(self) -> tuple[Path, list[AttackProfile]]:
        """Offline checks; returns the report directory and the attack profiles."""
        config = self.config
        preflight(config)
        if config.scan.interactive and not stdin_is_interactive():
            raise UsageError(
                "--interactive needs a terminal to ask questions",
                hint="Run it in an interactive shell, or drop --interactive.",
            )
        output_dir = prepare_output_dir(config.reporting.output_dir)
        from chaos_kitten.engine.scanner import load_scan_profiles

        profiles = load_scan_profiles(config)
        return output_dir, profiles

    def _llm(self) -> Any:
        """The optional AI assistant (``None`` when off).

        Every configured secret (identity tokens, passwords, API keys,
        sensitive ``target.headers``) is handed over so it is masked in every
        prompt, even where the target reflected it into evidence.
        """
        config = self.config.llm
        if config.provider == "none":
            return None
        from chaos_kitten.http.redaction import config_secrets
        from chaos_kitten.llm import create_assistant, describe_llm_status

        assistant = create_assistant(
            config,
            allowed_hosts=[self.config.target.host],
            secrets=config_secrets(self.config),
        )
        if assistant is None:
            status = describe_llm_status(config)
            if config.provider != "auto":
                self.state.warn(f"AI assistant off: {status['reason']}")
            elif not self.options.quiet:
                self.state.info(f"AI assistant off: {status['reason']}")
        return assistant

    def _header(self, profiles: list[AttackProfile]) -> None:
        state, config, options = self.state, self.config, self.options
        if options.banner and not options.quiet:
            print_banner(state.err)
        for note in options.notes:
            state.warn(note)
        for warning in config_warnings(config):
            state.err.print(Text.assemble(("WARNING: ", "bold red"), warning))
        if options.quiet:
            return
        spec = config.target.spec or "(none: looking for a spec on the target)"
        lines = [
            ("target", config.target.base_url),
            ("spec", spec),
            ("profiles", f"{len(profiles)} ({config.scan.intensity} intensity)"),
            (
                "reports",
                f"{', '.join(config.reporting.formats)} -> {config.reporting.output_dir}",
            ),
        ]
        if config.safety.dry_run:
            lines.append(
                ("mode", "dry run: requests are planned and recorded, never sent")
            )
        for label, value in lines:
            state.err.print(
                Text.assemble(
                    (f"{label:<9}", "dim"), clean(value, 300, single_line=True)
                ),
                soft_wrap=True,  # paths and URLs stay whole (copyable)
            )

    async def _run_engine(self, engine: EngineLike) -> ScanResult:
        loop = asyncio.get_running_loop()
        main_task = asyncio.current_task()

        def on_interrupt(signum: int) -> None:
            name = "Ctrl+C" if signum == signal.SIGINT else signal.Signals(signum).name
            if self.interrupted:
                self.state.err.print(
                    Text(f"Second {name}: abandoning the scan.", style="bold red")
                )
                if main_task is not None:
                    main_task.cancel()
                return
            self.interrupted = True
            again = "Ctrl+C" if signum == signal.SIGINT else "signal"
            self.state.err.print(
                Text(
                    f"Interrupted ({name}): the kitten is wrapping up and writing "
                    f"partial reports ({again} again to abandon).",
                    style="yellow",
                )
            )
            engine.cancel()

        # Remember the previous handlers: remove_signal_handler() would reset
        # them to the defaults, not to what the embedding program installed.
        installed: dict[int, Any] = {}
        for signum in INTERRUPT_SIGNALS:
            try:
                previous = signal.getsignal(signum)
                loop.add_signal_handler(signum, on_interrupt, int(signum))
            except (
                NotImplementedError,
                RuntimeError,
                ValueError,
                OSError,
            ):  # Windows, non-main thread
                continue
            installed[int(signum)] = previous
        try:
            return await engine.run()
        finally:
            for signum, previous in installed.items():
                loop.remove_signal_handler(signum)
                if previous is not None:
                    try:
                        signal.signal(signum, previous)
                    except (ValueError, OSError, TypeError):  # pragma: no cover
                        pass

    def execute(self) -> ScanOutcome:
        """Run the scan and produce every output; returns the outcome (does not exit)."""
        from chaos_kitten.engine import EventBus, RunStore

        state, config, options = self.state, self.config, self.options
        output_dir, profiles = self.prepare()
        # Read before the scan: a problem with the file must not cost the results.
        accepted = self._load_accepted()
        self._header(profiles)
        store = RunStore(options.data_dir)
        llm = self._llm()
        bus = EventBus()

        interceptor: InteractiveInterceptor | None = None
        if config.scan.interactive:
            interceptor = InteractiveInterceptor(state.err, on_quit=self._quit)

        engine = self.engine_factory(
            config,
            store=store,
            events=bus,
            llm=llm,
            interceptor=interceptor,
            profiles=profiles,
            name=options.name,
        )
        self.engine = engine
        mode = choose_mode(
            state.err, quiet=options.quiet, interactive=config.scan.interactive
        )
        progress = ScanProgress(
            state.err, mode=mode, show_info_logs=state.log_level > logging.INFO
        )
        unsubscribe = bus.subscribe(progress.handle)
        result: ScanResult | None = None
        try:
            with progress:
                try:
                    result = asyncio.run(self._run_engine(engine))
                except (KeyboardInterrupt, asyncio.CancelledError):
                    self.interrupted = True
                    result = getattr(engine, "result", None)
                    if result is None:
                        raise KeyboardInterrupt from None
        finally:
            unsubscribe()
        if result is None:  # pragma: no cover - asyncio.run returned nothing
            raise KeyboardInterrupt

        if accepted is not None:
            self._accept(result, accepted, store)
        fail_on = config.reporting.fail_on
        reports = write_result_reports(
            result,
            output_dir,
            list(config.reporting.formats),
            include_poc=config.reporting.include_poc,
            include_exchanges=config.reporting.include_exchanges,
            min_confidence=config.reporting.min_confidence,
            junit_fail_on=fail_on,
            spec_text=read_spec_text(local_spec_path(config)),
        )
        exit_code = scan_exit_code(
            result,
            fail_on,
            interrupted=self.interrupted,
            fail_on_untested=config.reporting.fail_on_untested,
        )
        summary = json_summary(
            result,
            reports=reports,
            exit_code=int(exit_code),
            data_dir=store.root,
            fail_on=fail_on,
        )
        self._github(result)
        self._present(result, reports, exit_code, summary)
        return ScanOutcome(
            result=result, exit_code=exit_code, reports=reports, summary=summary
        )

    def _load_accepted(self) -> list[AcceptedFinding] | None:
        file = self.config.reporting.accepted
        if not file:
            return None
        from chaos_kitten.accepted import load_accepted

        return load_accepted(file)

    def _accept(
        self, result: ScanResult, entries: list[AcceptedFinding], store: RunStore
    ) -> None:
        """Mark accepted findings, also in the stored scan (for the dashboard)."""
        from chaos_kitten.accepted import apply_accepted

        report = apply_accepted(result, entries)
        if store.exists(result.id):
            store.save_result(result)
        for warning in report.warnings:
            self.state.warn(warning)
        if report.unused and not self.options.quiet:
            self.state.info(
                f"{len(report.unused)} accepted finding(s) were not reported by this "
                f"scan. If they are fixed, delete them from {self.config.reporting.accepted}."
            )

    def _quit(self) -> None:
        self.interrupted = True
        if self.engine is not None:
            self.engine.cancel()

    def _github(self, result: ScanResult) -> None:
        if not is_github_actions(self.env):
            return
        # The only workflow commands the scan prints: past the output guard.
        emit_annotations(result, unguarded(sys.stderr), self.env)
        if not self.options.github_summary:
            return
        try:
            from chaos_kitten.reporting import render

            markdown = render(
                result,
                "markdown",
                include_poc=self.config.reporting.include_poc,
                min_confidence=self.config.reporting.min_confidence,
            )
        except Exception as exc:  # the summary is a convenience
            logger.warning("could not render the job summary: %s", exc)
            return
        append_step_summary(str(markdown), self.env)

    def _present(
        self,
        result: ScanResult,
        reports: dict[str, Path],
        exit_code: ExitCode,
        summary: dict[str, Any],
    ) -> None:
        state, options = self.state, self.options
        fail_on = self.config.reporting.fail_on
        if options.quiet:
            # One unwrapped line, so CI logs and greps see it whole.
            state.err.print(
                quiet_line(result, reports=reports, exit_code=int(exit_code)),
                soft_wrap=True,
            )
        else:
            render_summary(
                self.human,
                result,
                reports=reports,
                exit_code=int(exit_code),
                fail_on=fail_on,
                dry_run=self.config.safety.dry_run,
            )
        if options.json_output and options.print_json:
            sys.stdout.write(dumps_summary(summary) + "\n")
            sys.stdout.flush()


def run_scan(
    state: CliState,
    config: ChaosKittenConfig,
    options: RunOptions,
    *,
    engine_factory: EngineFactory | None = None,
    env: Mapping[str, str] | None = None,
) -> ScanOutcome:
    """Run a scan with the CLI's presentation; see :class:`ScanRunner`."""
    return ScanRunner(
        state, config, options, engine_factory=engine_factory, env=env
    ).execute()


__all__ = [
    "ENGINE_FACTORY",
    "INTERRUPT_SIGNALS",
    "REPORT_BASENAME",
    "EngineFactory",
    "EngineLike",
    "RunOptions",
    "ScanOutcome",
    "ScanRunner",
    "default_engine_factory",
    "read_spec_text",
    "run_scan",
    "stdin_is_interactive",
    "write_result_reports",
]
