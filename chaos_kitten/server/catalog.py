"""The attack-profile catalog behind ``/api/v1/profiles`` (and request validation).

Loads *every* profile — built-in plus the operator's ``scan.profile_dirs`` —
regardless of ``default_enabled``, in a worker thread, and caches the list for
``ttl`` seconds so custom profile edits show up without a restart.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Sequence
from typing import get_args

from chaos_kitten.models.profile import AttackProfile, ProfileCategory
from chaos_kitten.profiles import load_profiles
from chaos_kitten.server.schemas import ProfileSummary


def load_all_profiles(extra_dirs: Sequence[str] = ()) -> list[AttackProfile]:
    """Every available profile (blocking). Invalid custom profiles are skipped with a warning."""
    # Selecting every category loads all profiles, default-enabled or not.
    every_category = list(get_args(ProfileCategory))
    return load_profiles(
        extra_dirs=list(extra_dirs), include=every_category, strict=False
    )


def summarize(profile: AttackProfile) -> ProfileSummary:
    return ProfileSummary(
        id=profile.id,
        name=profile.name,
        category=profile.category,
        check=profile.check,
        severity=profile.severity.value,
        description=profile.description,
        tags=list(profile.tags),
        cwe=list(profile.cwe),
        owasp=list(profile.owasp),
        default_enabled=profile.default_enabled,
        experimental=profile.experimental,
        payload_count=len(profile.payloads),
    )


class ProfileCatalog:
    """Cached access to all profiles.

    Args:
        extra_dirs: custom profile directories (from the operator's defaults).
        ttl: seconds a loaded list is reused.
        loader: replaces :func:`load_all_profiles` (tests).
    """

    def __init__(
        self,
        extra_dirs: Sequence[str] = (),
        *,
        ttl: float = 60.0,
        loader: Callable[[Sequence[str]], list[AttackProfile]] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.extra_dirs = tuple(extra_dirs)
        self.ttl = ttl
        self._loader = loader or load_all_profiles
        self._clock = clock
        self._profiles: list[AttackProfile] | None = None
        self._loaded_at = 0.0
        self._lock: asyncio.Lock | None = None

    async def all(self) -> list[AttackProfile]:
        """Every profile, sorted by id."""
        if self._fresh():
            assert self._profiles is not None
            return self._profiles
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if not self._fresh():
                profiles = await asyncio.to_thread(self._loader, self.extra_dirs)
                self._profiles = sorted(profiles, key=lambda p: p.id)
                self._loaded_at = self._clock()
        assert self._profiles is not None
        return self._profiles

    def _fresh(self) -> bool:
        return self._profiles is not None and self._clock() - self._loaded_at < self.ttl

    async def get(self, profile_id: str) -> AttackProfile | None:
        for profile in await self.all():
            if profile.id == profile_id:
                return profile
        return None

    async def summaries(self) -> list[ProfileSummary]:
        return [summarize(p) for p in await self.all()]

    async def unknown_selectors(self, selectors: Sequence[str]) -> list[str]:
        """The selectors that match no profile id, category, check or tag."""
        if not selectors:
            return []
        profiles = await self.all()
        return [
            s for s in selectors if not any(p.matches_selector(s) for p in profiles)
        ]


__all__ = ["ProfileCatalog", "load_all_profiles", "summarize"]
