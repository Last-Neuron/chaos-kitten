"""Attack-profile library for Chaos Kitten.

A *profile* (historically a "toy") is a declarative YAML description of one
class of vulnerability test: where to attack (``targets``), with what
(``payloads``), and how to judge the response (either a built-in ``check``
with a hardened oracle, or the ``generic`` matcher engine). Profiles carry the
metadata that findings inherit: severity, CWE ids, OWASP API Security Top 10
(2023) / OWASP Top 10 (2021) mappings, remediation and references.

The built-in library ships inside the package (``builtin/*.yaml``) and is
loaded through :mod:`importlib.resources`, so it works identically from a
source checkout and an installed wheel. Users can add or override profiles by
pointing ``extra_dirs`` at their own directories.

See :mod:`chaos_kitten.profiles.loader` for the full public API and
:class:`chaos_kitten.models.profile.AttackProfile` for the schema.
"""

from __future__ import annotations

from chaos_kitten.profiles.loader import (
    VALID_CHECKS,
    ProfileIssue,
    builtin_profile_dir,
    load_profile_file,
    load_profiles,
    load_wordlist,
    validate_profile_dir,
)

__all__ = [
    "VALID_CHECKS",
    "ProfileIssue",
    "builtin_profile_dir",
    "load_profile_file",
    "load_profiles",
    "load_wordlist",
    "validate_profile_dir",
]
