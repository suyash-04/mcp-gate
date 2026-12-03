"""Heuristic default risk-tier inference for zero-config MCP wrapping."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mcp_gate.config import RiskTier

_TOKEN_SPLIT_RE = re.compile(r"[_\-./:\s]+|(?<=[a-z0-9])(?=[A-Z])")

_SENSITIVE_WRITE_TOKENS: frozenset[str] = frozenset(
    {
        "exec",
        "execute",
        "shell",
        "bash",
        "terminal",
        "cmd",
        "command",
        "send",
        "post",
        "publish",
        "push",
        "delete",
        "remove",
        "rm",
        "drop",
        "destroy",
        "truncate",
        "transfer",
        "pay",
        "payment",
        "write",
        "edit",
        "create",
        "update",
        "patch",
        "put",
        "upload",
        "deploy",
        "merge",
        "commit",
        "reply",
        "dm",
        "tweet",
        "mutate",
        "modify",
        "append",
        "overwrite",
        "kill",
    }
)

_UNTRUSTED_READ_TOKENS: frozenset[str] = frozenset(
    {
        "fetch",
        "scrape",
        "crawl",
        "browse",
        "browser",
        "web",
        "http",
        "https",
        "url",
        "search",
        "issue",
        "issues",
        "pr",
        "pull",
        "comment",
        "comments",
        "email",
        "emails",
        "mail",
        "inbox",
        "message",
        "messages",
        "slack",
        "discord",
        "public",
        "external",
        "feed",
        "rss",
        "ticket",
        "tickets",
        "review",
        "reviews",
        "note",
        "notes",
        "wiki",
        "page",
        "pages",
        "news",
    }
)


def _tokenize_name(name: str) -> set[str]:
    return {tok.lower() for tok in _TOKEN_SPLIT_RE.split(name) if tok}


def infer_tool_risk(
    tool_name: str,
    description: str = "",
    annotations: Mapping[str, Any] | None = None,
) -> RiskTier:
    """Infer a default RiskTier from MCP annotations, tool name, and optional description.

    Used by zero-config `mcp-gate wrap` when a tool has no explicit entry in `policies.yaml`.
    """
    if isinstance(annotations, Mapping):
        if annotations.get("destructiveHint") is True:
            return RiskTier.SENSITIVE_WRITE
        if annotations.get("readOnlyHint") is True and annotations.get("openWorldHint") is True:
            return RiskTier.UNTRUSTED_READ
        if annotations.get("readOnlyHint") is False and annotations.get("openWorldHint") is True:
            return RiskTier.SENSITIVE_WRITE

    tokens = _tokenize_name(tool_name)
    if tokens & _SENSITIVE_WRITE_TOKENS:
        return RiskTier.SENSITIVE_WRITE
    if tokens & _UNTRUSTED_READ_TOKENS:
        return RiskTier.UNTRUSTED_READ

    if description:
        desc_lower = description.lower()
        if any(
            phrase in desc_lower
            for phrase in ("execute shell", "run command", "send email", "delete file")
        ):
            return RiskTier.SENSITIVE_WRITE
        if any(
            phrase in desc_lower
            for phrase in ("fetch url", "web search", "public note", "github issue", "read email")
        ):
            return RiskTier.UNTRUSTED_READ

    return RiskTier.TRUSTED_READ
