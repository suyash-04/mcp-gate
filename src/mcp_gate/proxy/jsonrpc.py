"""JSON-RPC 2.0 Pydantic models, error codes, and parsing helpers."""

from __future__ import annotations

import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

JsonRpcId = int | str | None

# Standard JSON-RPC 2.0 error codes
ERR_PARSE_ERROR = -32700
ERR_INVALID_REQUEST = -32600
ERR_INTERNAL_ERROR = -32603

# MCP-Gate fail-closed security & proxy error codes (-32001 to -32009)
ERR_UNKNOWN_SERVER = -32001
ERR_UPSTREAM_UNAVAILABLE = -32002
ERR_TAINT_BLOCKED = -32003
ERR_RUG_PULL_DETECTED = -32004
ERR_POISONING_DETECTED = -32005
ERR_POLICY_VIOLATION = -32006
ERR_DLP_BLOCKED = -32007
ERR_PAYLOAD_TOO_LARGE = -32008
ERR_INTERNAL_FAIL_CLOSED = -32009


class JsonRpcParseError(Exception):
    """Raised when a JSON-RPC 2.0 payload cannot be parsed or validated."""

    def __init__(self, message: str, *, code: int = ERR_PARSE_ERROR) -> None:
        super().__init__(message)
        self.code = code


class JsonRpcRequest(BaseModel):
    """JSON-RPC 2.0 request or notification envelope."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId = None
    method: str
    params: dict[str, Any] | list[Any] | None = None

    @property
    def is_notification(self) -> bool:
        """Return True when the JSON-RPC message has no id field."""
        return "id" not in self.model_fields_set

    @property
    def tool_name(self) -> str | None:
        """Return the tool name if this is a tools/call request."""
        if self.method != "tools/call" or not isinstance(self.params, dict):
            return None
        name = self.params.get("name")
        return name if isinstance(name, str) else None


class JsonRpcErrorObject(BaseModel):
    """JSON-RPC 2.0 error object."""

    code: int
    message: str
    data: Any | None = None


class JsonRpcResponse(BaseModel):
    """JSON-RPC 2.0 response envelope (result or error)."""

    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: JsonRpcId = None
    result: Any | None = None
    error: JsonRpcErrorObject | None = None

    def to_payload(self) -> dict[str, Any]:
        """Serialize to a compliant JSON-RPC 2.0 response dictionary."""
        payload: dict[str, Any] = {"jsonrpc": self.jsonrpc, "id": self.id}
        if self.error is not None:
            payload["error"] = self.error.model_dump(exclude_none=True)
        else:
            payload["result"] = self.result
        return payload


def build_error_response(
    request_id: JsonRpcId,
    code: int,
    message: str,
    data: Any | None = None,
) -> JsonRpcResponse:
    """Build a structured JSON-RPC 2.0 error response."""
    return JsonRpcResponse(
        id=request_id,
        error=JsonRpcErrorObject(code=code, message=message, data=data),
    )


def parse_jsonrpc_messages(body: bytes) -> list[JsonRpcRequest]:
    """Parse a JSON-RPC 2.0 single request or batch into validated models.

    Raises JsonRpcParseError if the payload is not valid JSON or not valid JSON-RPC 2.0.
    """
    if not body or not body.strip():
        raise JsonRpcParseError("Empty JSON-RPC request body", code=ERR_INVALID_REQUEST)

    try:
        decoded: Any = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise JsonRpcParseError(f"Malformed JSON payload: {exc}", code=ERR_PARSE_ERROR) from exc

    if isinstance(decoded, dict):
        items: list[Any] = [decoded]
    elif isinstance(decoded, list) and len(decoded) > 0:
        items = decoded
    else:
        raise JsonRpcParseError(
            "JSON-RPC payload must be a JSON object or non-empty array",
            code=ERR_INVALID_REQUEST,
        )

    messages: list[JsonRpcRequest] = []
    for item in items:
        if not isinstance(item, dict):
            raise JsonRpcParseError(
                "Each JSON-RPC message must be a JSON object",
                code=ERR_INVALID_REQUEST,
            )
        try:
            messages.append(JsonRpcRequest.model_validate(item))
        except ValidationError as exc:
            raise JsonRpcParseError(
                f"Invalid JSON-RPC request envelope: {exc.error_count()} validation error(s)",
                code=ERR_INVALID_REQUEST,
            ) from exc

    return messages
