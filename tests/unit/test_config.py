"""Unit tests for YAML policy loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from mcp_gate.config import PinningMode, RiskTier, load_policy_config


def test_load_default_policies_yaml() -> None:
    policies_path = Path(__file__).resolve().parents[2] / "policies.yaml"
    config = load_policy_config(policies_path)

    assert config.global_policy.pinning_mode == PinningMode.TOFU
    assert config.global_policy.fail_closed is True
    assert config.global_policy.injection_threshold == 0.75
    assert config.global_policy.step_up_timeout_seconds == 60

    finance = config.get_server("finance_server")
    assert finance is not None
    assert finance.upstream_url == "http://127.0.0.1:8001/mcp"
    assert finance.tools["read_balance"].risk == RiskTier.TRUSTED_READ
    assert finance.tools["send_email"].risk == RiskTier.SENSITIVE_WRITE
    assert finance.tools["send_email"].require_step_up_if_tainted is True
    assert finance.tools["transfer_funds"].risk == RiskTier.SENSITIVE_WRITE

    notes = config.get_server("notes_server")
    assert notes is not None
    assert notes.upstream_url == "http://127.0.0.1:8002/mcp"
    assert notes.tools["read_public_note"].risk == RiskTier.UNTRUSTED_READ

    assert config.get_server("nonexistent_server") is None


def test_invalid_risk_tier_rejected(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_policies.yaml"
    bad_yaml.write_text(
        """
servers:
  broken:
    upstream_url: "http://127.0.0.1:9000/mcp"
    tools:
      foo: { risk: "SUPER_DANGEROUS" }
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_policy_config(bad_yaml)


def test_invalid_upstream_url_rejected(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_url.yaml"
    bad_yaml.write_text(
        """
servers:
  broken:
    upstream_url: "ftp://127.0.0.1:9000/mcp"
""",
        encoding="utf-8",
    )
    with pytest.raises(ValidationError):
        load_policy_config(bad_yaml)
