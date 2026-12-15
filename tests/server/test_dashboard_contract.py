"""The dashboard's TypeScript types mirror the server's JSON, field by field.

``dashboard/src/api/types.ts`` hand-mirrors the pydantic models the REST API
serialises. These tests parse it (interfaces, string-literal arrays and
unions) and compare it with the models, so a field added, renamed or removed
on either side fails here instead of in a browser.

Skipped when the dashboard sources are not around (e.g. an sdist).
"""

from __future__ import annotations

import re
import typing
from pathlib import Path
from typing import Any, Final

import pytest
from pydantic import BaseModel

import chaos_kitten.config.schema as config_schema
from chaos_kitten.engine.store import ScanSummary
from chaos_kitten.models import http as http_models
from chaos_kitten.models.common import Confidence, ParamLocation, Severity
from chaos_kitten.models.finding import Evidence, Finding
from chaos_kitten.models.profile import (
    AttackProfile,
    Matcher,
    ProfilePayload,
    ProfileTargets,
)
from chaos_kitten.models.scan import (
    FAILURE_KINDS,
    EndpointCoverage,
    EventType,
    ScanResult,
    ScanStats,
    ScanStatus,
)
from chaos_kitten.server import schemas
from chaos_kitten.server.errors import STATUS_CODES

TYPES_TS: Final = Path(__file__).resolve().parents[2] / "dashboard/src/api/types.ts"

pytestmark = pytest.mark.skipif(
    not TYPES_TS.is_file(), reason="dashboard sources not available"
)


# ------------------------------------------------------------------ parsing


def _source() -> str:
    text = TYPES_TS.read_text(encoding="utf-8")
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)  # block / JSDoc comments
    return re.sub(r"//[^\n]*", "", text)


def interface_fields(name: str) -> set[str]:
    """Top-level field names of ``export interface <name> { ... }``."""
    source = _source()
    match = re.search(rf"export interface {name}(?:<[^>]*>)? \{{", source)
    assert match, f"interface {name} not found in types.ts"
    depth, start = 1, match.end()
    fields: set[str] = set()
    line_start, line_depth = start, depth
    for index in range(start, len(source)):
        char = source[index]
        if char == "\n":
            line = source[line_start:index]
            if line_depth == 1:  # the depth where the line *starts*
                field = re.match(r"\s*([A-Za-z_][A-Za-z0-9_]*)\??\s*:", line)
                if field:
                    fields.add(field.group(1))
            line_start, line_depth = index + 1, depth
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return fields
    raise AssertionError(f"unterminated interface {name}")


def string_array(name: str) -> list[str]:
    """Items of ``export const <name> = ["a", "b"] as const``."""
    match = re.search(rf"export const {name} = \[(.*?)\] as const", _source(), re.S)
    assert match, f"const {name} not found in types.ts"
    return re.findall(r'"([^"]+)"', match.group(1))


def string_union(name: str) -> set[str]:
    """Members of ``export type <name> = "a" | "b" ...;``."""
    match = re.search(rf"export type {name} =(.*?);", _source(), re.S)
    assert match, f"type {name} not found in types.ts"
    return set(re.findall(r'"([^"]+)"', match.group(1)))


def model_fields(model: type[BaseModel]) -> set[str]:
    return set(model.model_fields) | set(model.model_computed_fields)


# -------------------------------------------------------------------- tests

#: TypeScript interface → the pydantic model whose JSON it describes.
READ_MODELS: Final[dict[str, type[BaseModel]]] = {
    "Finding": Finding,
    "Evidence": Evidence,
    "ScanResult": schemas.ScanDetail,
    "ScanStats": ScanStats,
    "EndpointCoverage": schemas.CoverageEntry,
    "McpRef": schemas.McpRef,
    "ScanSummary": ScanSummary,
    "Exchange": http_models.Exchange,
    "RequestRecord": http_models.RequestRecord,
    "ResponseRecord": http_models.ResponseRecord,
    "RequestSpec": http_models.RequestSpec,
    "JsonBody": http_models.JsonBody,
    "FormBody": http_models.FormBody,
    "MultipartBody": http_models.MultipartBody,
    "RawBody": http_models.RawBody,
    "GraphQLBody": http_models.GraphQLBody,
    "FilePart": http_models.FilePart,
    "AttackProfile": AttackProfile,
    "ProfileTargets": ProfileTargets,
    "ProfilePayload": ProfilePayload,
    "Matcher": Matcher,
    "HealthResponse": schemas.HealthResponse,
    "ServerInfo": schemas.ServerInfo,
    "ProfileSummary": schemas.ProfileSummary,
    "SpecPreview": schemas.SpecPreview,
    "SpecPreviewEndpoint": schemas.PreviewEndpoint,
    "SpecPreviewMcp": schemas.PreviewMcp,
    "TimeoutConfig": config_schema.TimeoutConfig,
    "RetryConfig": config_schema.RetryConfig,
    "ExecutorConfig": config_schema.ExecutorConfig,
    "SafetyConfig": config_schema.SafetyConfig,
    "ScanConfig": config_schema.ScanConfig,
    "LLMConfig": config_schema.LLMConfig,
}


@pytest.mark.parametrize("name", sorted(READ_MODELS))
def test_response_interfaces_match_the_models(name: str) -> None:
    assert interface_fields(name) == model_fields(READ_MODELS[name])


def test_scan_detail_only_adds_mcp_labels_to_the_result() -> None:
    """``GET /scans/{id}`` is a ScanResult whose coverage entries may carry ``mcp``."""
    assert model_fields(schemas.ScanDetail) == model_fields(ScanResult)
    assert model_fields(schemas.CoverageEntry) == model_fields(EndpointCoverage) | {
        "mcp"
    }


def test_request_bodies_match_the_server() -> None:
    assert interface_fields("ScanRequest") == set(schemas.ScanRequest.model_fields)
    assert interface_fields("SpecPreviewRequest") == set(
        schemas.SpecPreviewRequest.model_fields
    )


def test_config_defaults_sections() -> None:
    from chaos_kitten.server.routes import DEFAULT_SECTIONS

    assert interface_fields("ConfigDefaults") == set(DEFAULT_SECTIONS)


def test_identity_input_is_a_subset_of_the_identity_config() -> None:
    assert interface_fields("IdentityConfigInput") <= set(
        config_schema.IdentityConfig.model_fields
    )
    literal = config_schema.IdentityConfig.model_fields["type"].annotation
    assert string_union("IdentityType") == set(typing.get_args(literal))


def _literal(model: type[BaseModel], field: str) -> set[str]:
    return set(typing.get_args(model.model_fields[field].annotation))


def test_enumerations() -> None:
    assert set(string_array("SEVERITIES")) == {s.value for s in Severity}
    assert set(string_array("CONFIDENCES")) == {c.value for c in Confidence}
    assert set(string_array("PARAM_LOCATIONS")) == {p.value for p in ParamLocation}
    assert set(string_array("SCAN_STATUSES")) == {s.value for s in ScanStatus}
    assert set(string_array("EVENT_TYPES")) == set(typing.get_args(EventType))
    assert set(string_array("FAILURE_KINDS")) == set(FAILURE_KINDS)
    assert set(string_array("PROFILE_CATEGORIES")) == _literal(
        AttackProfile, "category"
    )
    assert string_union("ErrorKind") == {k.value for k in http_models.ErrorKind}
    assert string_union("MatcherType") == _literal(Matcher, "type")
    assert string_union("LLMProvider") == _literal(config_schema.LLMConfig, "provider")
    assert string_union("SpecFormatName") == set(
        typing.get_args(schemas.SpecFormatName)
    )
    from chaos_kitten.reporting.api import FORMAT_EXTENSIONS

    assert string_union("ReportFormat") == set(FORMAT_EXTENSIONS)


def test_error_codes_cover_the_server() -> None:
    codes = string_union("ApiErrorCode")
    server_codes: set[str] = set(STATUS_CODES.values()) | {"internal", "too_many_scans"}
    assert server_codes <= codes


def test_parser_sanity() -> None:
    """Guard the regex parser itself: nested object types are not flattened."""
    fields: Any = interface_fields("ServerInfo")
    assert "available" not in fields and "llm" in fields
