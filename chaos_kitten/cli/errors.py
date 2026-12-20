"""One error handler for every command.

:func:`handle_errors` wraps a command so that

* a :class:`~chaos_kitten.exceptions.ChaosKittenError` prints its message and
  hint in a red panel (no traceback unless ``-v``) and exits with the error's
  ``exit_code`` (``2``);
* Ctrl+C exits with ``130``;
* any other exception is reported as an internal error (exit ``3``) with a
  request to file a bug, and its traceback with ``-v``.

Usage errors detected by typer/click (unknown flag, bad choice) keep click's
own formatting and exit code ``2``.
"""

from __future__ import annotations

import functools
import traceback
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

import typer
from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.cli.exit_codes import ExitCode
from chaos_kitten.cli.state import CliState, get_state
from chaos_kitten.exceptions import ChaosKittenError
from chaos_kitten.url_credentials import mask_url_credentials

P = ParamSpec("P")
R = TypeVar("R")

ISSUES_URL = "https://github.com/Last-Neuron/chaos-kitten/issues"


class UsageError(ChaosKittenError):
    """Invalid combination of command-line options (exit code 2)."""


def error_panel(exc: ChaosKittenError, *, title: str = "Chaos Kitten hissed") -> Panel:
    """A red panel with the error message and, when present, its hint."""
    message = mask_url_credentials(exc.message or type(exc).__name__)
    body: list[Text] = [Text(clean(message))]
    if exc.hint:
        hint = mask_url_credentials(exc.hint)
        body.append(Text.assemble(("hint: ", "bold"), clean(hint)))
    return Panel(
        Group(*body),
        title=Text(title, style="bold red"),
        title_align="left",
        border_style="red",
        expand=False,
    )


def print_error(state: CliState, exc: ChaosKittenError) -> None:
    """Show ``exc`` on stderr (with its traceback when ``-v`` is on)."""
    if state.show_tracebacks and exc.__traceback__ is not None:
        state.err.print(
            Text(clean("".join(traceback.format_exception(exc))), style="dim")
        )
    state.err.print(error_panel(exc))


def print_internal_error(state: CliState, exc: BaseException) -> None:
    """Report an unexpected exception (a bug) without leaking a traceback by default."""
    if state.show_tracebacks:
        state.err.print(
            Text(clean("".join(traceback.format_exception(exc))), style="dim")
        )
    message = f"internal error: {type(exc).__name__}: {clean(exc, 500)}"
    hint = (
        "This is a bug in Chaos Kitten. Re-run with -v for the traceback and "
        f"report it at {ISSUES_URL}"
        if not state.show_tracebacks
        else f"This is a bug in Chaos Kitten. Please report it at {ISSUES_URL}"
    )
    state.err.print(
        error_panel(
            ChaosKittenError(message, hint=hint),
            title="Chaos Kitten fell off the table",
        )
    )


def _is_context(value: object) -> bool:
    """A click/typer context (typer passes its vendored click ``Context``)."""
    return isinstance(value, typer.Context) or (
        hasattr(value, "find_root")
        and hasattr(value, "obj")
        and hasattr(value, "command")
    )


def _find_state(args: tuple[Any, ...], kwargs: dict[str, Any]) -> CliState:
    for value in (*args, *kwargs.values()):
        if _is_context(value):
            return get_state(value)
    return get_state(None)


def handle_errors(fn: Callable[P, R]) -> Callable[P, R]:
    """Decorate a typer command with the shared error handling (see module docs).

    The command should accept a ``ctx: typer.Context`` parameter so the
    handler can use the invocation's consoles and verbosity.
    """

    @functools.wraps(fn)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return fn(*args, **kwargs)
        except typer.Exit:
            raise
        except KeyboardInterrupt:
            state = _find_state(args, kwargs)
            state.err.print(
                Text(
                    "Interrupted. The kitten curls up and goes to sleep.",
                    style="yellow",
                )
            )
            raise typer.Exit(int(ExitCode.INTERRUPTED)) from None
        except ChaosKittenError as exc:
            print_error(_find_state(args, kwargs), exc)
            raise typer.Exit(int(exc.exit_code)) from None
        except (typer.BadParameter, typer.Abort):
            raise
        except Exception as exc:
            if _is_click_exception(exc):
                raise
            print_internal_error(_find_state(args, kwargs), exc)
            raise typer.Exit(int(ExitCode.INCOMPLETE)) from None

    return wrapper


def _is_click_exception(exc: BaseException) -> bool:
    """Click's own exceptions (usage errors, aborts) keep click's handling."""
    module = type(exc).__module__ or ""
    return module.startswith(("click", "typer"))


__all__ = [
    "ISSUES_URL",
    "UsageError",
    "error_panel",
    "handle_errors",
    "print_error",
    "print_internal_error",
]
