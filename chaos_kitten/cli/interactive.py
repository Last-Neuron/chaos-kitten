"""``scan --interactive``: review every request before it is sent.

:class:`InteractiveInterceptor` is installed as the executor's request
interceptor. For each request it shows the method, path, query, headers and
body, then asks::

    Send it? [y]es / [n]o (skip) / [e]dit / [a]ll (stop asking) / [q]uit

* ``y`` sends the request, ``n`` skips it (recorded as blocked "skipped by
  user"), ``a`` sends this and every following request, ``q`` skips it and
  cancels the scan (partial reports are still written);
* ``e`` opens the request as JSON in ``$EDITOR``; the edited request is
  validated and shown again.

Prompts run in a worker thread (``asyncio.to_thread``) so the event loop is
never blocked, and an ``asyncio.Lock`` keeps concurrent requests from
interleaving their prompts. All request text comes from the target or its
spec, so it is shown through :func:`~chaos_kitten.cli._text.clean` as plain
:class:`~rich.text.Text` (never markup).
"""

from __future__ import annotations

import asyncio
import json
import os
import shlex
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.prompt import Prompt
from rich.text import Text

from chaos_kitten.cli._text import clean
from chaos_kitten.http.redaction import is_sensitive_header
from chaos_kitten.models.http import (
    FormBody,
    GraphQLBody,
    JsonBody,
    MultipartBody,
    RawBody,
    RequestSpec,
)

CHOICES: Final = ("y", "n", "e", "a", "q")
_BODY_PREVIEW: Final = 1500

#: ``ask(prompt, choices, default) -> answer``
AskFn = Callable[[str, tuple[str, ...], str], str]
#: ``edit(text) -> edited text`` (``None`` when the editor was closed without saving)
EditFn = Callable[[str], "str | None"]


def describe_request(spec: RequestSpec) -> Text:
    """A sanitized, multi-line description of ``spec`` for the prompt."""
    text = Text()
    text.append(f"{clean(spec.method, 10)} ", style="bold")
    text.append(clean(spec.path, 300, single_line=True), style="bold cyan")
    if spec.path_params:
        params = ", ".join(
            f"{clean(k, 40)}={clean(v, 80, single_line=True)}"
            for k, v in spec.path_params.items()
        )
        text.append(f"\n  path params: {params}")
    for name, value in spec.query:
        text.append(
            f"\n  ?{clean(name, 60, single_line=True)}={clean(value, 200, single_line=True)}"
        )
    for name, value in spec.headers.items():
        shown = (
            "<redacted>"
            if is_sensitive_header(name)
            else clean(value, 200, single_line=True)
        )
        text.append(f"\n  {clean(name, 60, single_line=True)}: {shown}")
    for name in spec.cookies:
        text.append(f"\n  cookie {clean(name, 60, single_line=True)}=<redacted>")
    identity = spec.identity if spec.identity is not None else "none (no credentials)"
    text.append(f"\n  identity: {clean(identity, 60)}", style="dim")
    if spec.destructive:
        text.append("\n  marked destructive", style="bold red")
    body = _body_preview(spec)
    if body:
        text.append("\n  body: ", style="dim")
        text.append(clean(body, _BODY_PREVIEW))
    return text


def _body_preview(spec: RequestSpec) -> str:
    body = spec.body
    if body is None:
        return ""
    if isinstance(body, JsonBody):
        return json.dumps(body.value, ensure_ascii=False, default=str)
    if isinstance(body, FormBody):
        return "&".join(f"{k}={v}" for k, v in body.fields)
    if isinstance(body, MultipartBody):
        fields = [f"{k}={v}" for k, v in body.fields]
        files = [f"{f.field}=@{f.filename}" for f in body.files]
        return " ".join(fields + files)
    if isinstance(body, RawBody):
        return body.content
    if isinstance(body, GraphQLBody):
        return body.query + (
            f"  variables={json.dumps(body.variables, default=str)}"
            if body.variables
            else ""
        )
    return ""  # pragma: no cover - exhaustive


def default_ask(console: Console) -> AskFn:
    def ask(prompt: str, choices: tuple[str, ...], default: str) -> str:
        return Prompt.ask(
            escape(prompt), console=console, choices=list(choices), default=default
        )

    return ask


def editor_command(env: Mapping[str, str] | None = None) -> list[str]:
    """``$VISUAL`` / ``$EDITOR`` split into argv (``notepad``/``vi`` when unset)."""
    environ = os.environ if env is None else env
    raw = (environ.get("VISUAL") or environ.get("EDITOR") or "").strip()
    if not raw:
        return ["notepad"] if os.name == "nt" else ["vi"]
    return shlex.split(raw, posix=os.name != "nt")


def default_edit(text: str) -> str | None:
    """Open ``text`` in the user's editor; ``None`` if the editor failed.

    The temporary file is private (mode 0600) and always deleted: it holds
    the request as it will be sent, credentials included.
    """
    fd, name = tempfile.mkstemp(prefix="chaos-kitten-request-", suffix=".json")
    path = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            completed = subprocess.run([*editor_command(), str(path)], check=False)
        except OSError:
            return None
        if completed.returncode != 0:
            return None
        return path.read_text(encoding="utf-8")
    finally:
        path.unlink(missing_ok=True)


class InteractiveInterceptor:
    """Async request interceptor that asks the user about every request."""

    def __init__(
        self,
        console: Console,
        *,
        on_quit: Callable[[], None],
        ask: AskFn | None = None,
        edit: EditFn | None = None,
    ) -> None:
        self.console = console
        self.on_quit = on_quit
        self.ask = ask or default_ask(console)
        self.edit = edit or default_edit
        self.approve_all = False
        self.quit = False
        self.sent = 0
        self.skipped = 0
        self.edited = 0
        self._lock: asyncio.Lock | None = None

    async def __call__(self, spec: RequestSpec) -> RequestSpec | None:
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self.quit:
                self.skipped += 1
                return None
            if self.approve_all:
                self.sent += 1
                return spec
            return await asyncio.to_thread(self.decide, spec)

    def decide(self, spec: RequestSpec) -> RequestSpec | None:
        """Blocking prompt loop for one request (runs in a worker thread)."""
        current = spec
        while True:
            self.console.print(
                Panel(
                    describe_request(current),
                    title="next request",
                    title_align="left",
                    border_style="magenta",
                    expand=False,
                )
            )
            answer = (
                self.ask("Send it? y=yes n=skip e=edit a=all q=quit", CHOICES, "y")
                .strip()
                .lower()[:1]
            )
            if answer == "y":
                self.sent += 1
                return current
            if answer == "n":
                self.skipped += 1
                return None
            if answer == "a":
                self.approve_all = True
                self.sent += 1
                self.console.print(
                    Text(
                        "Sending every remaining request without asking.",
                        style="yellow",
                    )
                )
                return current
            if answer == "q":
                self.quit = True
                self.skipped += 1
                self.console.print(
                    Text(
                        "Stopping the scan; partial results will be saved.",
                        style="yellow",
                    )
                )
                self.on_quit()
                return None
            if answer == "e":
                edited = self._edit(current)
                if edited is not None:
                    current = edited
                    self.edited += 1
                continue
            self.console.print(
                Text(f"Please answer one of: {', '.join(CHOICES)}", style="red")
            )

    def _edit(self, spec: RequestSpec) -> RequestSpec | None:
        original = spec.model_dump_json(indent=2)
        try:
            changed = self.edit(original)
        except Exception as exc:  # editor missing or failed to start
            self.console.print(
                Text(f"could not open an editor: {clean(exc, 200)}", style="red")
            )
            return None
        if changed is None or changed.strip() == original.strip():
            self.console.print(Text("No changes.", style="dim"))
            return None
        try:
            edited = RequestSpec.model_validate_json(changed)
        except ValidationError as exc:
            self.console.print(
                Text(
                    f"invalid request, keeping the original: {clean(exc, 600)}",
                    style="red",
                )
            )
            return None
        if spec.destructive and not edited.destructive:
            # Editing must not launder a destructive request past the safety policy.
            edited = edited.model_copy(update={"destructive": True})
        return edited


__all__ = [
    "CHOICES",
    "AskFn",
    "EditFn",
    "InteractiveInterceptor",
    "default_ask",
    "default_edit",
    "describe_request",
]
