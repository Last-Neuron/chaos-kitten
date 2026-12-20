"""Where scan data lives, and how scans are named.

The data directory holds the scan history (``scans/<id>/...``) written by
:class:`~chaos_kitten.engine.store.RunStore`. It is resolved, in order, from

1. an explicit override (the CLI's ``--data-dir`` / the server's ``data_dir``);
2. the ``CHAOS_KITTEN_HOME`` environment variable;
3. the platform's per-user data directory
   (``platformdirs.user_data_dir("chaos-kitten")``, e.g.
   ``~/.local/share/chaos-kitten`` on Linux).

It is never the current working directory, so scanning a project never drops
state files into it.
"""

from __future__ import annotations

import os
import re
import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

#: Environment variable that overrides the default data directory.
DATA_DIR_ENV: Final = "CHAOS_KITTEN_HOME"
APP_NAME: Final = "chaos-kitten"

#: Scan ids are short, filesystem- and URL-safe tokens.
_SCAN_ID_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def data_dir(
    override: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the Chaos Kitten data directory (not created here).

    Args:
        override: explicit directory (``--data-dir``); wins over everything.
        env: environment mapping to read ``CHAOS_KITTEN_HOME`` from
            (defaults to :data:`os.environ`; injectable for tests).

    Returns:
        An absolute path. ``~`` is expanded.
    """
    if override is not None and str(override).strip():
        return Path(override).expanduser().resolve()
    environ = os.environ if env is None else env
    from_env = environ.get(DATA_DIR_ENV, "").strip()
    if from_env:
        return Path(from_env).expanduser().resolve()
    import platformdirs

    return Path(platformdirs.user_data_dir(APP_NAME, appauthor=False)).resolve()


def new_scan_id(now: datetime | None = None) -> str:
    """A new, sortable scan id like ``"20261208-065300-ab12cd"`` (UTC time + random)."""
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return f"{moment:%Y%m%d-%H%M%S}-{secrets.token_hex(3)}"


def is_valid_scan_id(scan_id: str) -> bool:
    """Whether ``scan_id`` is safe to use as a directory name (no traversal)."""
    return (
        isinstance(scan_id, str)
        and bool(_SCAN_ID_RE.match(scan_id))
        and scan_id not in (".", "..")
        and ".." not in scan_id
    )


__all__ = ["APP_NAME", "DATA_DIR_ENV", "data_dir", "is_valid_scan_id", "new_scan_id"]
