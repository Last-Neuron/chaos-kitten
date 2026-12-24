"""Single source of truth for the Chaos Kitten version.

Read by hatchling at build time (``[tool.hatch.version]``) and re-exported as
``chaos_kitten.__version__``. The release workflow checks that the git tag
(``vX.Y.Z``) equals this value.
"""

from __future__ import annotations

__version__ = "1.1.0"
