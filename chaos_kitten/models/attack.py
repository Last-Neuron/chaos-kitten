"""Planned work: injection points and attack cases."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from chaos_kitten.models.common import ParamLocation, Severity
from chaos_kitten.models.http import RequestSpec


class InjectionPoint(BaseModel):
    """A single place in a request where a payload is inserted.

    ``name`` is the parameter name; for body fields it is the JSON pointer
    (``/user/email``) for JSON bodies or the field name for form bodies.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    location: ParamLocation
    name: str
    json_type: str = "string"  # declared schema type of the original value

    @property
    def label(self) -> str:
        return f"{self.location.value}:{self.name}"

    @property
    def display_name(self) -> str:
        """Human-friendly parameter name (``user.email`` for ``/user/email``)."""
        if self.location == ParamLocation.BODY and self.name.startswith("/"):
            return self.name.lstrip("/").replace("/", ".") or "(body)"
        return self.name


class Payload(BaseModel):
    """An attack value. Usually a string; may be any JSON value (``true``)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    value: Any
    destructive: bool = False
    description: str | None = None

    @property
    def text(self) -> str:
        return self.value if isinstance(self.value, str) else repr(self.value)


class AttackCase(BaseModel):
    """A unit of active-testing work: one check against one target location.

    The planner enumerates attack cases (endpoint × injection point × profile);
    the check named by ``check`` then decides which payloads to send through
    ``base_request`` (a valid, benign request for the endpoint), compares the
    responses with the baseline, and stops early once a vulnerability is
    confirmed. ``injection`` is ``None`` for endpoint-level checks such as
    missing authentication or BOLA.
    """

    model_config = ConfigDict(extra="forbid")

    id: str
    profile_id: str
    check: str
    endpoint_key: str
    injection: InjectionPoint | None = None
    base_request: RequestSpec
    severity: Severity = Severity.MEDIUM
    metadata: dict[str, Any] = Field(default_factory=dict)
