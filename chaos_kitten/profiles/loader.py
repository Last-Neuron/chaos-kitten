"""Loading and validation of attack profiles ("toys").

This module is the single source of truth for turning on-disk profile YAML
files into validated :class:`~chaos_kitten.models.profile.AttackProfile`
objects. It loads the built-in profile library that ships inside the wheel
(via :mod:`importlib.resources`, so it works from an installed package with no
dependence on the current working directory) and, optionally, extra
user-supplied directories that can add new profiles or override built-in ones
by id.

Public API
----------
``load_profiles``
    Load the selected set of profiles (built-in plus extra dirs), applying
    ``include`` / ``exclude`` selectors and the ``default_enabled`` default.
``load_profile_file``
    Load and validate a single profile file.
``validate_profile_dir``
    Lint a directory of profiles, returning a list of
    :class:`ProfileIssue` (never raising) so a CLI can report every problem.
``builtin_profile_dir``
    The importlib ``Traversable`` of the bundled ``builtin/`` directory.
``load_wordlist``
    Load a packaged wordlist (``data/*.txt`` or ``data/*.json``).

Security note
-------------
Profile files are configuration, but extra directories may come from an
untrusted source (a shared repository, a downloaded pack). We therefore use
``yaml.safe_load`` (never ``yaml.load``), cap the file size, forbid unknown
keys (the pydantic models use ``extra="forbid"``), compile every regex at
load time, and validate that every ``check`` names a real detector. Nothing
here executes profile content; it is only parsed and validated.
"""

from __future__ import annotations

import json
import logging
import re
import sys
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # ``importlib.resources.abc`` only exists on Python >= 3.11.
    if sys.version_info >= (3, 11):
        from importlib.resources.abc import Traversable
    else:
        from importlib.abc import Traversable

import yaml
from pydantic import ValidationError

from chaos_kitten.exceptions import ProfileError
from chaos_kitten.models.profile import AttackProfile

logger = logging.getLogger(__name__)

#: Package that holds the bundled ``builtin/`` and ``data/`` directories.
_PACKAGE = "chaos_kitten.profiles"

#: Hard cap on a single profile file (defence against accidental huge inputs).
_MAX_PROFILE_BYTES = 1 * 1024 * 1024  # 1 MiB
#: Hard cap on a single wordlist file.
_MAX_WORDLIST_BYTES = 8 * 1024 * 1024  # 8 MiB

#: The complete set of detection checks a profile may reference. Keep this in
#: sync with ``chaos_kitten.detection`` (the registry of active checks). A
#: profile naming a check outside this set can never run, so loading one is an
#: error. ``generic`` is the matcher-driven fallback defined in the schema.
VALID_CHECKS: frozenset[str] = frozenset(
    {
        "generic",
        # injection-style (per injection point)
        "sqli",
        "nosqli",
        "xss",
        "ssti",
        "xxe",
        "path_traversal",
        "command_injection",
        "ssrf",
        "open_redirect",
        "fuzz",
        # LLM / agent endpoints (instruction override + system-prompt leak)
        "prompt_injection",
        # endpoint-level
        "auth_missing",
        "bola",
        "mass_assignment",
        "cors",
        "http_methods",
        "rate_limit",
        "jwt",
        "race",
        # MCP servers (endpoint-level, on the MCP endpoint's tools/list)
        "mcp_auth_missing",
    }
)


@dataclass(frozen=True, slots=True)
class ProfileIssue:
    """One problem found while validating a profile file.

    ``file`` is the path (or logical name) of the offending file and
    ``message`` is a human-readable description. ``profile_id`` and ``field``
    are filled in when they can be determined, to help pinpoint the fault.
    """

    file: str
    message: str
    profile_id: str | None = None
    field: str | None = None

    def __str__(self) -> str:  # pragma: no cover - convenience only
        where = self.file
        if self.field:
            where = f"{where} ({self.field})"
        return f"{where}: {self.message}"


# --------------------------------------------------------------------------- IO


def _read_text(source: Traversable | Path, *, max_bytes: int) -> str:
    """Read UTF-8 text from a filesystem path or importlib ``Traversable``.

    Enforces ``max_bytes`` to avoid loading a pathologically large file.
    """
    data = source.read_bytes()
    if len(data) > max_bytes:
        raise ProfileError(
            f"{_name_of(source)} is too large "
            f"({len(data)} bytes > {max_bytes} byte limit)."
        )
    return data.decode("utf-8", errors="replace")


def _name_of(source: Traversable | Path) -> str:
    """Best-effort display name for a path or traversable."""
    name = getattr(source, "name", None)
    return str(name) if name else str(source)


def _parse_yaml(text: str, *, file: str) -> dict[str, Any]:
    """Safely parse a single YAML document, requiring a mapping at the top."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ProfileError(f"{file}: invalid YAML: {exc}") from exc
    if doc is None:
        raise ProfileError(f"{file}: file is empty.")
    if not isinstance(doc, dict):
        raise ProfileError(
            f"{file}: expected a mapping at the top level, got {type(doc).__name__}."
        )
    return doc


def _validation_detail(exc: ValidationError) -> tuple[str, str]:
    """Reduce a pydantic error to a ``(field, message)`` pair for reporting."""
    first = exc.errors()[0]
    loc = ".".join(str(p) for p in first.get("loc", ())) or "<root>"
    msg = first.get("msg", "invalid value")
    return loc, msg


def _build_profile(doc: dict[str, Any], *, file: str) -> AttackProfile:
    """Validate a parsed document into an :class:`AttackProfile`.

    Raises :class:`ProfileError` (carrying the file and the offending field)
    on any validation failure, including an unknown ``check`` id.
    """
    try:
        profile = AttackProfile.model_validate(doc)
    except ValidationError as exc:
        field, msg = _validation_detail(exc)
        raise ProfileError(
            f"{file}: invalid profile",
            hint=f"field '{field}': {msg}",
        ) from exc
    except re.error as exc:
        # Defensive: a schema regex that slips through unwrapped should still
        # surface as a ProfileError rather than a bare re.error.
        raise ProfileError(f"{file}: invalid regular expression: {exc}") from exc

    if profile.check not in VALID_CHECKS:
        raise ProfileError(
            f"{file}: profile {profile.id!r} uses unknown check {profile.check!r}",
            hint=f"valid checks: {', '.join(sorted(VALID_CHECKS))}",
        )
    return profile


# -------------------------------------------------------------------- discovery


def builtin_profile_dir() -> Traversable:
    """Return the importlib ``Traversable`` of the bundled ``builtin/`` dir.

    Works from a source checkout and from an installed wheel; it never depends
    on the current working directory.
    """
    return files(_PACKAGE) / "builtin"


def _data_dir() -> Traversable:
    return files(_PACKAGE) / "data"


def _iter_profile_sources(
    directory: Traversable | Path,
) -> list[tuple[str, Traversable | Path]]:
    """Yield ``(name, source)`` for every ``*.yaml``/``*.yml`` file in a dir.

    Results are sorted by name for deterministic load order.
    """
    found: list[tuple[str, Traversable | Path]] = []
    if isinstance(directory, Path):
        if not directory.is_dir():
            raise ProfileError(f"{directory}: not a directory.")
        for path in sorted(directory.iterdir()):
            if path.is_file() and path.suffix in (".yaml", ".yml"):
                found.append((path.name, path))
    else:
        entries = sorted(directory.iterdir(), key=_name_of)
        for entry in entries:
            name = _name_of(entry)
            if entry.is_file() and name.endswith((".yaml", ".yml")):
                found.append((name, entry))
    return found


# ------------------------------------------------------------------ public API


def load_profile_file(path: str | Path) -> AttackProfile:
    """Load and validate a single profile YAML file.

    Raises :class:`ProfileError` (with the file and offending field) if the
    file is missing, unreadable, malformed, or fails schema validation.
    """
    p = Path(path)
    if not p.is_file():
        raise ProfileError(f"{p}: profile file not found.")
    text = _read_text(p, max_bytes=_MAX_PROFILE_BYTES)
    doc = _parse_yaml(text, file=str(p))
    return _build_profile(doc, file=str(p))


def validate_profile_dir(path: str | Path) -> list[ProfileIssue]:
    """Validate every profile in a directory without raising.

    Returns a list of :class:`ProfileIssue`; an empty list means the directory
    is clean. Reports malformed files, schema violations, unknown checks,
    duplicate ids and uncompilable regexes (regex compilation happens inside
    the schema validators). Useful for ``chaos-kitten profiles validate``.
    """
    issues: list[ProfileIssue] = []
    seen_ids: dict[str, str] = {}

    directory: Traversable | Path = Path(path)
    try:
        sources = _iter_profile_sources(directory)
    except ProfileError as exc:
        return [ProfileIssue(file=str(path), message=str(exc))]

    if not sources:
        issues.append(
            ProfileIssue(file=str(path), message="no profile files (*.yaml) found")
        )

    for name, source in sources:
        try:
            text = _read_text(source, max_bytes=_MAX_PROFILE_BYTES)
            doc = _parse_yaml(text, file=name)
            profile = _build_profile(doc, file=name)
        except ProfileError as exc:
            issues.append(
                ProfileIssue(file=name, message=exc.message, field=exc.hint)
            )
            continue

        if profile.id in seen_ids:
            issues.append(
                ProfileIssue(
                    file=name,
                    message=(
                        f"duplicate profile id {profile.id!r} "
                        f"(already defined in {seen_ids[profile.id]})"
                    ),
                    profile_id=profile.id,
                    field="id",
                )
            )
        else:
            seen_ids[profile.id] = name

    return issues


def _load_dir(
    directory: Traversable | Path,
    *,
    into: dict[str, AttackProfile],
    strict: bool,
    source_label: str,
) -> None:
    """Load every profile in ``directory`` into the ``into`` mapping.

    Later profiles with the same id override earlier ones (so extra dirs
    override built-ins). In ``strict`` mode any invalid file raises; otherwise
    it is logged and skipped.
    """
    for name, source in _iter_profile_sources(directory):
        try:
            text = _read_text(source, max_bytes=_MAX_PROFILE_BYTES)
            doc = _parse_yaml(text, file=name)
            profile = _build_profile(doc, file=name)
        except ProfileError:
            if strict:
                raise
            logger.warning("Skipping invalid profile %s in %s", name, source_label)
            continue
        into[profile.id] = profile


def _matches_any(profile: AttackProfile, selectors: tuple[str, ...]) -> bool:
    return any(profile.matches_selector(sel) for sel in selectors)


def load_profiles(
    *,
    extra_dirs: tuple[str | Path, ...] | list[str | Path] = (),
    include: tuple[str, ...] | list[str] = (),
    exclude: tuple[str, ...] | list[str] = (),
    strict: bool = True,
) -> list[AttackProfile]:
    """Load the selected attack profiles.

    Load order is built-in first, then each directory in ``extra_dirs``
    (so a user profile with the same ``id`` overrides a built-in). Selection:

    * ``include`` empty  -> every profile whose ``default_enabled`` is true.
    * ``include`` given  -> every profile matching any selector, regardless of
      ``default_enabled`` (asking for a profile by name opts it in).
    * ``exclude`` always removes matching profiles afterwards.

    Selectors match a profile's id, category or tag (see
    :meth:`AttackProfile.matches_selector`).

    In ``strict`` mode an invalid built-in or extra profile raises
    :class:`ProfileError`; otherwise invalid files are skipped with a warning
    (the built-in library is always expected to be valid). The returned list
    is sorted by id for deterministic scans.

    Raises :class:`ProfileError` if the built-in library itself is empty or
    contains duplicate ids, or (in strict mode) on any invalid profile.
    """
    include_t = tuple(str(s) for s in include)
    exclude_t = tuple(str(s) for s in exclude)

    profiles: dict[str, AttackProfile] = {}

    # Built-ins: these must always be clean. Detect duplicate ids explicitly
    # (a dict would silently drop one), since uniqueness is a hard invariant.
    builtin = builtin_profile_dir()
    builtin_seen: set[str] = set()
    for name, source in _iter_profile_sources(builtin):
        text = _read_text(source, max_bytes=_MAX_PROFILE_BYTES)
        doc = _parse_yaml(text, file=name)
        profile = _build_profile(doc, file=name)
        if profile.id in builtin_seen:
            raise ProfileError(
                f"duplicate built-in profile id {profile.id!r} (in {name})"
            )
        builtin_seen.add(profile.id)
        profiles[profile.id] = profile

    if not profiles:
        raise ProfileError("no built-in profiles found; the package is broken.")

    for directory in extra_dirs:
        _load_dir(
            Path(directory),
            into=profiles,
            strict=strict,
            source_label=str(directory),
        )

    all_profiles = list(profiles.values())

    if include_t:
        selected = [p for p in all_profiles if _matches_any(p, include_t)]
    else:
        selected = [p for p in all_profiles if p.default_enabled]

    if exclude_t:
        selected = [p for p in selected if not _matches_any(p, exclude_t)]

    return sorted(selected, key=lambda p: p.id)


def load_wordlist(name: str) -> list[str]:
    """Load a packaged wordlist from ``profiles/data/``.

    ``name`` may be given with or without an extension; ``.txt`` and ``.json``
    are tried in that order. Semantics:

    * ``.txt``  – one entry per line; blank lines and ``#`` comment lines are
      skipped and surrounding whitespace is stripped.
    * ``.json`` – a list of values becomes a list of strings; an object with a
      ``categories`` mapping (or any mapping of lists) is flattened, in key
      order, into a single list of strings.

    Raises :class:`ProfileError` if the wordlist cannot be found or parsed.
    """
    data = _data_dir()
    candidates: list[str]
    if name.endswith((".txt", ".json")):
        candidates = [name]
    else:
        candidates = [f"{name}.txt", f"{name}.json"]

    source: Traversable | None = None
    chosen = ""
    for candidate in candidates:
        entry = data / candidate
        if entry.is_file():
            source = entry
            chosen = candidate
            break
    if source is None:
        raise ProfileError(
            f"wordlist {name!r} not found in profiles/data/",
            hint=f"tried: {', '.join(candidates)}",
        )

    text = _read_text(source, max_bytes=_MAX_WORDLIST_BYTES)

    if chosen.endswith(".json"):
        # json.loads (not yaml.safe_load) so control characters such as
        # ￿ and \u0000 in fuzzing corpora round-trip instead of being
        # rejected by the YAML reader.
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ProfileError(f"{chosen}: invalid JSON: {exc}") from exc
        return _flatten_json_wordlist(parsed, file=chosen)

    out: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        out.append(stripped)
    return out


def _flatten_json_wordlist(parsed: Any, *, file: str) -> list[str]:
    """Turn a parsed JSON wordlist into a flat list of strings."""
    if isinstance(parsed, list):
        return [str(item) for item in parsed]
    if isinstance(parsed, dict):
        categories = parsed.get("categories", parsed)
        if not isinstance(categories, dict):
            raise ProfileError(f"{file}: 'categories' must be a mapping.")
        out: list[str] = []
        for _key, value in sorted(categories.items()):
            if isinstance(value, list):
                out.extend(str(item) for item in value)
        return out
    raise ProfileError(f"{file}: expected a JSON list or object of lists.")


__all__ = [
    "VALID_CHECKS",
    "ProfileIssue",
    "builtin_profile_dir",
    "load_profile_file",
    "load_profiles",
    "load_wordlist",
    "validate_profile_dir",
]
