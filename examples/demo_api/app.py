"""Vulnerable Kitten Lab -- backwards-compatible entry point.

.. warning::

   The lab contains **intentional security vulnerabilities** (VULN-01 to
   VULN-12, see README.md). Run it only on your own machine (it binds
   ``127.0.0.1`` by default) or inside the provided container.

The implementation now ships inside the package as :mod:`chaos_kitten.demo.lab`
(``pip install 'chaos-kitten[demo]'`` then ``chaos-kitten demo``). This file
re-exports it so the existing ways of starting the lab keep working::

    python examples/demo_api/app.py                 # http://127.0.0.1:5000
    PORT=8080 python examples/demo_api/app.py       # another port (LAB_HOST: bind address)
    flask --app examples/demo_api/app.py run        # uses create_app()

Embedding (e.g. in an end-to-end test)::

    from chaos_kitten.demo.lab import start_lab_server
    with start_lab_server() as server:   # ephemeral port on 127.0.0.1
        ...  # scan server.url

In a source checkout without an installed ``chaos_kitten``, the package next
to this repository is used, so only Flask needs to be installed.
"""

from __future__ import annotations

import sys
from pathlib import Path


def _ensure_package_importable() -> None:
    try:
        import chaos_kitten  # noqa: F401
    except ModuleNotFoundError as exc:
        if exc.name != "chaos_kitten":
            raise
        root = Path(__file__).resolve().parents[2]
        if not (root / "chaos_kitten" / "demo" / "lab.py").is_file():
            raise
        sys.path.insert(0, str(root))


_ensure_package_importable()

from chaos_kitten.demo.lab import (  # noqa: E402
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEMO_USERS,
    LAB_NAME,
    LAB_VERSION,
    DemoUser,
    LabServer,
    create_app,
    fake_leaked_secrets,
    hash_password,
    is_loopback,
    main,
    resolve_bind_address,
    run_lab,
    start_lab_server,
)

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "DEMO_USERS",
    "LAB_NAME",
    "LAB_VERSION",
    "DemoUser",
    "LabServer",
    "create_app",
    "fake_leaked_secrets",
    "hash_password",
    "is_loopback",
    "main",
    "resolve_bind_address",
    "run_lab",
    "start_lab_server",
]

if __name__ == "__main__":
    raise SystemExit(main())
