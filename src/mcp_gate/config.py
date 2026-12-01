"""Application settings and YAML policy configuration models."""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class RiskTier(StrEnum):
    """Tool risk classifications defined in policies.yaml."""

    TRUSTED_READ = "TRUSTED_READ"
    UNTRUSTED_READ = "UNTRUSTED_READ"
    SENSITIVE_WRITE = "SENSITIVE_WRITE"
    CRITICAL_BLOCKED = "CRITICAL_BLOCKED"


class PinningMode(StrEnum):
    """Schema pinning enforcement mode."""

    TOFU = "tofu"
    STRICT = "strict"


class EnforcementMode(StrEnum):
    """Proxy enforcement mode: hard-block (enforce) or audit-only (shadow)."""

    ENFORCE = "enforce"
    SHADOW = "shadow"


class ToolPolicy(BaseModel):
    """Per-tool security policy."""

    risk: RiskTier
    require_step_up_if_tainted: bool = False
    allowed_domains: list[str] = Field(default_factory=list)
    max_amount: float | None = Field(default=None, gt=0.0)
    block_secrets: bool = True


class ServerPolicy(BaseModel):
    """Upstream MCP server routing and tool classification policy."""

    upstream_url: str
    tools: dict[str, ToolPolicy] = Field(default_factory=dict)

    @field_validator("upstream_url")
    @classmethod
    def _validate_upstream_url(cls, value: str) -> str:
        stripped = value.strip()
        if not (stripped.startswith("http://") or stripped.startswith("https://")):
            raise ValueError("upstream_url must start with 'http://' or 'https://'")
        return stripped


class GlobalPolicy(BaseModel):
    """Global MCP-Gate enforcement settings."""

    pinning_mode: PinningMode = PinningMode.TOFU
    enforcement_mode: EnforcementMode = EnforcementMode.ENFORCE
    fail_closed: bool = True
    injection_threshold: float = Field(default=0.75, ge=0.0, le=1.0)
    step_up_timeout_seconds: int = Field(default=60, gt=0)


class PolicyConfig(BaseModel):
    """Top-level representation of policies.yaml."""

    model_config = ConfigDict(populate_by_name=True)

    global_policy: GlobalPolicy = Field(default_factory=GlobalPolicy, alias="global")
    servers: dict[str, ServerPolicy] = Field(default_factory=dict)

    def get_server(self, server_id: str) -> ServerPolicy | None:
        """Return the configured policy for server_id, or None if not registered."""
        return self.servers.get(server_id)


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables (MCP_GATE_*)."""

    model_config = SettingsConfigDict(
        env_prefix="MCP_GATE_",
        env_file=".env",
        extra="ignore",
    )

    policies_path: Path = Path("policies.yaml")
    database_url: str = "postgresql://mcp_gate:mcp_gate@127.0.0.1:5433/mcp_gate"
    redis_url: str = "redis://127.0.0.1:6379/0"
    taint_ttl_seconds: int = Field(default=3600, gt=0)
    onnx_model_path: Path = Path("models/deberta_injection_int8.onnx")
    onnx_tokenizer_path: Path = Path("models/tokenizer/tokenizer.json")
    onnx_max_tokens: int = Field(default=512, gt=0)
    onnx_stride_overlap: int = Field(default=64, ge=0)
    onnx_intra_op_threads: int = Field(default=4, gt=0)
    onnx_max_chunks: int = Field(default=16, gt=0)
    max_request_body_bytes: int = Field(default=1_048_576, gt=0)
    admin_api_token: str | None = None
    session_signing_secret: str | None = None
    session_signing_key_path: Path = Path("data/session_hmac.key")
    audit_signing_private_key_hex: str | None = None
    audit_signing_key_path: Path = Path("data/audit_ed25519.key")
    enforcement_mode: EnforcementMode | None = None
    otel_exporter: Literal["none", "console", "otlp"] = "none"
    otel_service_name: str = "mcp-gate"
    otel_endpoint: str | None = None
    upstream_timeout_seconds: float = Field(default=30.0, gt=0.0)
    log_level: str = "INFO"


def load_policy_config(path: Path) -> PolicyConfig:
    """Load and validate policies.yaml from disk."""
    raw_text = path.read_text(encoding="utf-8")
    parsed: Any = yaml.safe_load(raw_text)
    if parsed is None:
        return PolicyConfig()
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected a YAML mapping at top level of {path}")
    return PolicyConfig.model_validate(parsed)
