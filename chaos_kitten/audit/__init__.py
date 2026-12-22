"""``chaos-kitten audit``: static checks of the files that steer coding agents.

A repository can carry instructions, skills, hooks and MCP server configs that
an AI agent loads by itself. :func:`audit_path` reads those files and reports
what a reviewer would want to know before an agent does. It runs nothing,
starts no MCP server, follows no link and uses no network.

* :mod:`~chaos_kitten.audit.files` finds the files and reads them safely;
* :mod:`~chaos_kitten.audit.text` checks instructions, skills and scripts;
* :mod:`~chaos_kitten.audit.configs` checks MCP configs, settings and hooks;
* :mod:`~chaos_kitten.audit.runner` puts the findings into a ``ScanResult``,
  so every report format works.
"""

from __future__ import annotations

from chaos_kitten.audit.rules import RULES, AuditRule
from chaos_kitten.audit.runner import audit_path

__all__ = ["RULES", "AuditRule", "audit_path"]
