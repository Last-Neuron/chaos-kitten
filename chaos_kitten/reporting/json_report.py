"""JSON report: the :class:`ScanResult` itself, serialized.

The document is exactly ``ScanResult.model_dump(mode="json")`` of the prepared
result, so it can be loaded back with ``ScanResult.model_validate_json`` and
re-rendered into any other format (``chaos-kitten report scan.json -f html``).
"""

from __future__ import annotations

from chaos_kitten.models.common import json_safe
from chaos_kitten.models.scan import ScanResult
from chaos_kitten.reporting._text import json_text

__all__ = ["render_json"]


def render_json(result: ScanResult, *, indent: int | None = 2) -> str:
    """Serialize an already prepared ``result`` as pretty JSON (UTF-8 text)."""
    return json_text(json_safe(result).model_dump(mode="json"), indent=indent) + "\n"
