"""Per-invocation CLI state: Rich consoles, verbosity and logging.

The root callback builds one :class:`CliState` per process invocation and
stores it in ``ctx.obj``; commands read it with :func:`get_state`. Two
consoles keep machine output clean:

* ``out`` (stdout) — what a command produces: tables, profiles, diffs;
* ``err`` (stderr) — banners, progress, warnings and errors.

Both resolve ``sys.stdout`` / ``sys.stderr`` lazily, so they work with
:class:`typer.testing.CliRunner` and with redirected streams.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Final

import typer
from rich.console import Console
from rich.text import Text

from chaos_kitten.cli._text import clean

#: Environment variable with the default log level (``-v`` overrides it).
LOG_LEVEL_ENV: Final = "CHAOS_KITTEN_LOG_LEVEL"
_LEVELS: Final = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "WARN": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
_LEVEL_STYLES: Final = {
    logging.DEBUG: ("debug", "dim"),
    logging.INFO: ("info", "cyan"),
    logging.WARNING: ("warning", "yellow"),
    logging.ERROR: ("error", "bold red"),
    logging.CRITICAL: ("critical", "bold red"),
}


def make_console(*, stderr: bool, no_color: bool = False) -> Console:
    """A console for stdout or stderr (``NO_COLOR`` is honoured by Rich itself)."""
    return Console(
        stderr=stderr,
        no_color=no_color or None,  # None: let Rich read NO_COLOR / TERM
        highlight=False,
        soft_wrap=False,
    )


@dataclass
class CliState:
    """Options shared by every command of one invocation."""

    verbosity: int = 0
    no_color: bool = False
    out: Console = field(default_factory=lambda: make_console(stderr=False))
    err: Console = field(default_factory=lambda: make_console(stderr=True))
    log_level: int = logging.WARNING

    @classmethod
    def create(
        cls,
        *,
        verbosity: int = 0,
        no_color: bool = False,
        env: Mapping[str, str] | None = None,
    ) -> CliState:
        """Build the state and configure logging for this invocation."""
        state = cls(
            verbosity=verbosity,
            no_color=no_color,
            out=make_console(stderr=False, no_color=no_color),
            err=make_console(stderr=True, no_color=no_color),
        )
        state.log_level = resolve_log_level(
            verbosity, os.environ if env is None else env
        )
        configure_logging(state.log_level, state.err)
        return state

    @property
    def show_tracebacks(self) -> bool:
        """Tracebacks are shown with ``-v`` (or a DEBUG log level)."""
        return self.verbosity > 0 or self.log_level <= logging.DEBUG

    # ------------------------------------------------------------- messages

    def warn(self, message: str) -> None:
        """Print a warning line on stderr (``message`` is plain text, not markup).

        Line breaks are shown as ``\\n``: messages can quote the target.
        """
        self.err.print(
            Text.assemble(("warning: ", "yellow"), clean(message, single_line=True))
        )

    def info(self, message: str) -> None:
        """Print an informational line on stderr (plain text, one line)."""
        self.err.print(Text(clean(message, single_line=True), style="dim"))


def get_state(ctx: typer.Context | None) -> CliState:
    """The :class:`CliState` of this invocation (a default one if missing)."""
    obj = ctx.obj if ctx is not None else None
    if isinstance(obj, CliState):
        return obj
    state = CliState.create()
    if ctx is not None:
        ctx.obj = state
    return state


def resolve_log_level(verbosity: int, env: Mapping[str, str]) -> int:
    """``-vv`` → DEBUG, ``-v`` → INFO, else ``$CHAOS_KITTEN_LOG_LEVEL``, else WARNING."""
    if verbosity >= 2:
        return logging.DEBUG
    if verbosity == 1:
        return logging.INFO
    raw = env.get(LOG_LEVEL_ENV, "").strip().upper()
    return _LEVELS.get(raw, logging.WARNING)


class ConsoleLogHandler(logging.Handler):
    """Write log records to a Rich console as ``level: message`` (sanitized).

    The message is kept on one line (line breaks shown as ``\\n``): log
    messages can quote target-controlled text, which must not start lines of
    its own (CI logs parse some line prefixes as commands).
    """

    def __init__(self, console: Console, level: int = logging.NOTSET) -> None:
        super().__init__(level)
        self.console = console

    def emit(self, record: logging.LogRecord) -> None:
        try:
            message = record.getMessage()
            label, style = _LEVEL_STYLES.get(record.levelno, ("log", ""))
            text = Text.assemble(
                (f"{label}: ", style), clean(message, single_line=True)
            )
            if record.exc_info and self.level <= logging.DEBUG:
                text.append(
                    "\n" + clean(logging.Formatter().formatException(record.exc_info))
                )
            self.console.print(text)
        except Exception:  # pragma: no cover - logging must never raise
            self.handleError(record)


def configure_logging(level: int, console: Console) -> None:
    """Route the ``chaos_kitten`` loggers to ``console`` at ``level``.

    Replaces the handler installed by a previous invocation in the same
    process (tests run many invocations).
    """
    logger = logging.getLogger("chaos_kitten")
    for handler in list(logger.handlers):
        if isinstance(handler, ConsoleLogHandler):
            logger.removeHandler(handler)
    handler = ConsoleLogHandler(console, level)
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False


__all__ = [
    "LOG_LEVEL_ENV",
    "CliState",
    "ConsoleLogHandler",
    "configure_logging",
    "get_state",
    "make_console",
    "resolve_log_level",
]
