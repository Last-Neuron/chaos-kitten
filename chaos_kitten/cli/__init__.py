"""The ``chaos-kitten`` command-line interface.

``app`` is the typer application; ``main`` is the console-script entry point
(``chaos-kitten = "chaos_kitten.cli:main"``). See :mod:`chaos_kitten.cli.app`.
"""

from __future__ import annotations

from chaos_kitten.cli.app import app, main

__all__ = ["app", "main"]
