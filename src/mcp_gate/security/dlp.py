"""Outbound DLP secret scanner and declarative argument policy evaluator."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, Field

from mcp_gate.config import ToolPolicy

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "api_secret_key",
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
)

_EMAIL_FIELD_NAMES: frozenset[str] = frozenset(
    {"to", "cc", "bcc", "recipient", "recipients", "email", "email_address"}
)
_EMAIL_ADDRESS_RE = re.compile(r"[\w.+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


class DlpVerdict(BaseModel):
    """Result of evaluating outbound tool arguments against DLP & argument rules."""

    blocked: bool = False
    reasons: list[str] = Field(default_factory=list)


def _iter_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, Mapping):
        for val in obj.values():
            found.extend(_iter_strings(val))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            found.extend(_iter_strings(item))
    return found


def scan_arguments_for_secrets(arguments: Mapping[str, Any]) -> list[str]:
    """Return rule names for any credential/secret patterns found (never returns raw secrets)."""
    matched_rules: list[str] = []
    seen: set[str] = set()
    for text in _iter_strings(arguments):
        for rule_name, pattern in _SECRET_PATTERNS:
            if rule_name not in seen and pattern.search(text):
                seen.add(rule_name)
                matched_rules.append(f"Outbound DLP blocked secret pattern '{rule_name}'")
    return matched_rules


def evaluate_argument_policy(
    arguments: Mapping[str, Any],
    tool_policy: ToolPolicy | None,
) -> DlpVerdict:
    """Evaluate outbound arguments against secret DLP, allowed_domains, and max_amount."""
    reasons: list[str] = []

    block_secrets = tool_policy.block_secrets if tool_policy is not None else True
    if block_secrets:
        reasons.extend(scan_arguments_for_secrets(arguments))

    if tool_policy is not None and tool_policy.allowed_domains:
        allowed = {d.lower().lstrip("@") for d in tool_policy.allowed_domains}
        for key, value in arguments.items():
            if key.lower() not in _EMAIL_FIELD_NAMES:
                continue
            for text in _iter_strings(value):
                for match in _EMAIL_ADDRESS_RE.finditer(text):
                    domain = match.group(1).lower()
                    if domain not in allowed:
                        reasons.append(
                            f"Recipient domain '{domain}' not in allowed_domains {sorted(allowed)}"
                        )

    if tool_policy is not None and tool_policy.max_amount is not None:
        raw_amount = arguments.get("amount")
        if isinstance(raw_amount, (int, float)) and not isinstance(raw_amount, bool):
            if float(raw_amount) > tool_policy.max_amount:
                reasons.append(
                    f"Amount {raw_amount} exceeds max_amount policy ({tool_policy.max_amount})"
                )

    return DlpVerdict(blocked=bool(reasons), reasons=reasons)
