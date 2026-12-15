"""Ingest-specific exception types.

All of them derive from :class:`chaos_kitten.exceptions.SpecError`, so callers
only need to catch that one type.
"""

from __future__ import annotations

from chaos_kitten.exceptions import SpecError


class SpecNotFoundError(SpecError, FileNotFoundError):
    """The spec (or a file it references) does not exist.

    Also a :class:`FileNotFoundError`, so plain ``except FileNotFoundError``
    handlers keep working.
    """


class SpecTooLargeError(SpecError):
    """A document exceeds the configured byte, node or alias budget."""


__all__ = ["SpecError", "SpecNotFoundError", "SpecTooLargeError"]
