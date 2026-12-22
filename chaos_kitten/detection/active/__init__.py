"""Active checks: each sends crafted requests and compares with the baseline."""

from __future__ import annotations

from chaos_kitten.detection.active.access_control import (
    AuthMissingCheck,
    BolaCheck,
    MassAssignmentCheck,
)
from chaos_kitten.detection.active.file_read import PathTraversalCheck, XxeCheck
from chaos_kitten.detection.active.function_access import BflaCheck
from chaos_kitten.detection.active.generic import GenericCheck
from chaos_kitten.detection.active.injection_markers import (
    CommandInjectionCheck,
    SstiCheck,
)
from chaos_kitten.detection.active.jwt import JwtCheck
from chaos_kitten.detection.active.mcp import McpAuthMissingCheck
from chaos_kitten.detection.active.misconfig import (
    CorsCheck,
    HttpMethodsCheck,
    RateLimitCheck,
)
from chaos_kitten.detection.active.nosqli import NosqliCheck
from chaos_kitten.detection.active.prompt_injection import PromptInjectionCheck
from chaos_kitten.detection.active.sqli import SqliCheck
from chaos_kitten.detection.active.urls import OpenRedirectCheck, SsrfCheck
from chaos_kitten.detection.active.xss import XssCheck

__all__ = [
    "AuthMissingCheck",
    "BflaCheck",
    "BolaCheck",
    "CommandInjectionCheck",
    "CorsCheck",
    "GenericCheck",
    "HttpMethodsCheck",
    "JwtCheck",
    "MassAssignmentCheck",
    "McpAuthMissingCheck",
    "NosqliCheck",
    "OpenRedirectCheck",
    "PathTraversalCheck",
    "PromptInjectionCheck",
    "RateLimitCheck",
    "SqliCheck",
    "SsrfCheck",
    "SstiCheck",
    "XssCheck",
    "XxeCheck",
]
