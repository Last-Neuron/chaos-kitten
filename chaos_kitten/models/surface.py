"""The normalized API surface: what every ingester produces and every planner reads.

OpenAPI 2/3.0/3.1, Postman collections, GraphQL introspection and crawling all
normalize into :class:`ApiSurface`, so nothing downstream ever touches a raw
spec dictionary again.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from chaos_kitten.models.common import ParamLocation

SpecFormat = Literal[
    "openapi-2.0",
    "openapi-3.0",
    "openapi-3.1",
    "postman-2.1",
    "graphql",
    "crawl",
    "manual",
    "mcp",
]


class _Model(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class Parameter(_Model):
    """A declared request parameter (path, query, header or cookie)."""

    name: str
    location: ParamLocation
    required: bool = False
    json_schema: dict[str, Any] = Field(default_factory=dict, alias="schema")
    example: Any = None
    description: str | None = None

    @property
    def type(self) -> str:
        t = self.json_schema.get("type", "string")
        if isinstance(t, list):  # OAS 3.1 ["string", "null"]
            t = next((x for x in t if x != "null"), "string")
        return str(t)


class RequestBody(_Model):
    """A request body as declared by the spec (schema already $ref-resolved)."""

    media_type: str = "application/json"
    json_schema: dict[str, Any] = Field(default_factory=dict, alias="schema")
    required: bool = False
    example: Any = None
    alternative_media_types: list[str] = Field(default_factory=list)

    @property
    def is_json(self) -> bool:
        mt = self.media_type.lower()
        return mt == "application/json" or mt.endswith("+json")

    @property
    def is_form(self) -> bool:
        return self.media_type.lower() == "application/x-www-form-urlencoded"

    @property
    def is_multipart(self) -> bool:
        return self.media_type.lower().startswith("multipart/")

    @property
    def is_xml(self) -> bool:
        mt = self.media_type.lower()
        return mt in ("application/xml", "text/xml") or mt.endswith("+xml")


class SecurityScheme(_Model):
    """A declared authentication mechanism (OpenAPI ``securitySchemes``)."""

    name: str
    type: Literal["http", "apiKey", "oauth2", "openIdConnect", "mutualTLS"]
    scheme: str | None = None  # http: "bearer" / "basic"
    location: ParamLocation | None = None  # apiKey: header / query / cookie
    param_name: str | None = None  # apiKey: header/query/cookie name
    bearer_format: str | None = None
    description: str | None = None


class GraphQLOperation(_Model):
    """A GraphQL root field, with a generated executable document."""

    operation_type: Literal["query", "mutation", "subscription"]
    field_name: str
    document: str
    variables_schema: dict[str, Any] = Field(default_factory=dict)


McpToolKind = Literal["tool", "server"]


class McpTool(_Model):
    """An MCP (Model Context Protocol) tool, or the MCP server itself.

    MCP servers speak JSON-RPC 2.0 over one Streamable HTTP endpoint, so every
    tool shares that endpoint's path. ``kind="tool"`` describes one entry of
    ``tools/list``; ``kind="server"`` is the pseudo-operation for the endpoint
    as a whole (its baseline is a ``tools/list`` call), which anchors
    endpoint-wide checks such as missing authentication.

    ``endpoint`` is the configured MCP endpoint exactly as requests use it: a
    path relative to the target (``"/mcp"``) or an absolute in-scope URL.
    """

    endpoint: str
    kind: McpToolKind = "tool"
    name: str = ""
    title: str | None = None
    description: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = Field(default_factory=dict)
    # Server-level facts from ``initialize`` (kind="server" only).
    server_info: dict[str, str] = Field(default_factory=dict)
    capabilities: list[str] = Field(default_factory=list)
    protocol_version: str | None = None

    @property
    def read_only_hint(self) -> bool:
        """True only when the server explicitly annotates ``readOnlyHint: true``.

        MCP defaults ``readOnlyHint`` to false, so a missing or non-boolean
        annotation never counts as read-only.
        """
        return self.annotations.get("readOnlyHint") is True

    @property
    def destructive_hint(self) -> bool:
        """``destructiveHint`` as MCP defines it: true unless explicitly false."""
        return self.annotations.get("destructiveHint") is not False


class Endpoint(_Model):
    """One operation: an HTTP method on a path template."""

    method: str
    path: str
    operation_id: str | None = None
    summary: str | None = None
    description: str | None = None
    tags: list[str] = Field(default_factory=list)
    parameters: list[Parameter] = Field(default_factory=list)
    request_body: RequestBody | None = None
    response_codes: list[str] = Field(default_factory=list)
    # OpenAPI semantics: ``None`` = not declared; ``[]`` = explicitly public;
    # otherwise a list of alternative requirement sets (each a list of scheme
    # names that must all be satisfied).
    security: list[list[str]] | None = None
    # The same requirement sets with their OAuth2/OIDC scopes, in raw OpenAPI
    # shape (``[{"oauth": ["read"]}, {}]``). ``None`` when not declared.
    security_requirements: list[dict[str, list[str]]] | None = None
    # Absolute server URL the spec declares for this operation (informational).
    base_url: str | None = None
    # Path prefix that must precede ``path`` on the wire, relative to the scan
    # target (e.g. ``/v1`` from ``servers``/``basePath``). Request builders
    # send ``base_path + path`` relative to the configured target base URL.
    base_path: str = ""
    deprecated: bool = False
    graphql: GraphQLOperation | None = None
    mcp: McpTool | None = None
    source: SpecFormat = "openapi-3.0"

    @field_validator("method")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()

    @field_validator("path")
    @classmethod
    def _leading_slash(cls, v: str) -> str:
        return v if v.startswith("/") else "/" + v

    @property
    def key(self) -> str:
        """Stable identifier, e.g. ``"GET /users/{id}"``.

        GraphQL operations share one HTTP endpoint, so their key carries the
        root field: ``"POST /graphql#query.user"``. MCP tools likewise carry
        the tool name (``"POST /mcp#tool.get_weather"``); the MCP server
        pseudo-operation is keyed by the endpoint alone (``"POST /mcp"``).
        Absolute MCP endpoint URLs appear verbatim in the key.
        """
        if self.mcp is not None:
            if self.mcp.kind == "server":
                return f"{self.method} {self.mcp.endpoint}"
            return f"{self.method} {self.mcp.endpoint}#tool.{self.mcp.name}"
        if self.graphql is not None:
            gql = self.graphql
            return f"{self.method} {self.path}#{gql.operation_type}.{gql.field_name}"
        return f"{self.method} {self.path}"

    @property
    def requires_auth(self) -> bool:
        """True when the spec declares that credentials are required."""
        if not self.security:
            return False
        # An empty requirement set ({}) inside the list means "auth optional".
        return all(len(req) > 0 for req in self.security)

    def params_in(self, location: ParamLocation) -> list[Parameter]:
        return [p for p in self.parameters if p.location == location]


class ApiSurface(_Model):
    """Everything known about the target API."""

    title: str | None = None
    version: str | None = None
    spec_format: SpecFormat = "manual"
    servers: list[str] = Field(default_factory=list)
    endpoints: list[Endpoint] = Field(default_factory=list)
    security_schemes: dict[str, SecurityScheme] = Field(default_factory=dict)
    global_security: list[list[str]] | None = None
    warnings: list[str] = Field(default_factory=list)

    def find(self, method: str, path: str) -> Endpoint | None:
        method = method.upper()
        for ep in self.endpoints:
            if ep.method == method and ep.path == path:
                return ep
        return None
