"""Chaos Kitten — the adorable API security scanner that knocks things off your tables.

Library usage::

    import asyncio
    from chaos_kitten import ScanEngine, load_config

    config = load_config("chaos-kitten.yaml")
    result = asyncio.run(ScanEngine(config).run())
    for finding in result.findings:
        print(finding.severity.value, finding.title, finding.endpoint)
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from chaos_kitten._version import __version__

if TYPE_CHECKING:
    from chaos_kitten.config import ChaosKittenConfig, load_config
    from chaos_kitten.engine import ScanEngine
    from chaos_kitten.models import Finding, ScanResult, Severity

_LAZY = {
    "ChaosKittenConfig": ("chaos_kitten.config", "ChaosKittenConfig"),
    "load_config": ("chaos_kitten.config", "load_config"),
    "ScanEngine": ("chaos_kitten.engine", "ScanEngine"),
    "Finding": ("chaos_kitten.models", "Finding"),
    "ScanResult": ("chaos_kitten.models", "ScanResult"),
    "Severity": ("chaos_kitten.models", "Severity"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY:
        import importlib

        module_name, attr = _LAZY[name]
        return getattr(importlib.import_module(module_name), attr)
    raise AttributeError(f"module 'chaos_kitten' has no attribute {name!r}")


__all__ = [
    "ChaosKittenConfig",
    "Finding",
    "ScanEngine",
    "ScanResult",
    "Severity",
    "__version__",
    "load_config",
]
