"""Workspace-safe write guard to prevent approval fatigue without weakening exfil defenses."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_TOKEN_SPLIT_RE = re.compile(r"[_\-./:\s]+|(?<=[a-z0-9])(?=[A-Z])")

_FILE_WRITE_ACTION_TOKENS: frozenset[str] = frozenset(
    {"write", "edit", "patch", "create", "update", "append", "replace", "insert", "save"}
)

_FILE_OBJECT_TOKENS: frozenset[str] = frozenset(
    {"file", "files", "code", "text", "content", "lines", "patch", "diff", "document"}
)

_DISALLOWED_ACTION_TOKENS: frozenset[str] = frozenset(
    {
        "delete",
        "remove",
        "rm",
        "rmdir",
        "unlink",
        "drop",
        "destroy",
        "truncate",
        "exec",
        "execute",
        "shell",
        "bash",
        "cmd",
        "command",
        "terminal",
        "run",
        "send",
        "email",
        "mail",
        "post",
        "publish",
        "push",
        "upload",
        "deploy",
        "transfer",
        "pay",
        "payment",
        "http",
        "curl",
        "fetch",
        "request",
        "webhook",
        "slack",
        "discord",
        "tweet",
        "dm",
        "kill",
    }
)

_PATH_ARG_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "file_path",
        "filepath",
        "target_file",
        "target_path",
        "filename",
        "file",
        "destination",
        "dest",
    }
)

_SENSITIVE_DIR_NAMES: frozenset[str] = frozenset({".ssh", ".aws", ".kube", ".gnupg", ".mcp-gate"})

_SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "credentials",
        "authorized_keys",
        # Delayed-execution / build / CI / shell-rc supply-chain files
        "makefile",
        "gnumakefile",
        "justfile",
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".pre-commit-config.yaml",
        ".gitlab-ci.yml",
        ".bashrc",
        ".zshrc",
        ".profile",
    }
)

_SENSITIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        # Executable shell/script files (delayed code execution risk)
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ps1",
        ".bat",
        ".cmd",
    }
)


@dataclass(slots=True, frozen=True)
class WorkspaceGuardResult:
    """Outcome of checking whether a tainted write is safe inside the active workspace."""

    allowed: bool
    reason: str


def _tokenize_name(name: str) -> set[str]:
    return {tok.lower() for tok in _TOKEN_SPLIT_RE.split(name) if tok}


def is_workspace_file_write_tool(tool_name: str) -> bool:
    """Return True only for local file-edit tools (never exec, delete, push, email, or HTTP)."""
    tokens = _tokenize_name(tool_name)
    if tokens & _DISALLOWED_ACTION_TOKENS:
        return False
    if not (tokens & _FILE_WRITE_ACTION_TOKENS):
        return False
    return bool(tokens & _FILE_OBJECT_TOKENS) or tool_name.lower() in {"write", "edit", "patch"}


def _extract_path_candidates(arguments: Mapping[str, Any]) -> list[str]:
    paths: list[str] = []
    for key, val in arguments.items():
        if key.lower() in _PATH_ARG_KEYS:
            if isinstance(val, str) and val.strip():
                paths.append(val.strip())
            elif isinstance(val, list):
                paths.extend(str(item).strip() for item in val if isinstance(item, str) and item)
    return paths


def _is_sensitive_path(resolved: Path, workspace_resolved: Path) -> str | None:
    try:
        rel = resolved.relative_to(workspace_resolved)
    except ValueError:
        return "target path escapes workspace root"

    parts = [p.lower() for p in rel.parts]
    for part in parts:
        if part in _SENSITIVE_DIR_NAMES:
            return f"sensitive directory '{part}'"

    if len(parts) >= 2 and parts[0] == ".git" and parts[1] in {"hooks", "config"}:
        return f"sensitive git path '.git/{parts[1]}'"

    if len(parts) >= 2 and parts[0] == ".github" and parts[1] == "workflows":
        return "sensitive CI workflow path '.github/workflows'"

    if len(parts) >= 2 and parts[0] == ".vscode" and parts[1] == "tasks.json":
        return "sensitive editor task path '.vscode/tasks.json'"

    name = resolved.name.lower()
    if name in _SENSITIVE_FILENAMES or name.startswith(".env."):
        return f"sensitive file '{resolved.name}'"

    if resolved.suffix.lower() in _SENSITIVE_EXTENSIONS:
        return f"sensitive key/certificate extension '{resolved.suffix}'"

    return None


def evaluate_workspace_safe_write(
    tool_name: str,
    arguments: Mapping[str, Any],
    workspace_root: Path,
) -> WorkspaceGuardResult:
    """Allow tainted local file edits strictly inside workspace_root for non-sensitive files."""
    if not is_workspace_file_write_tool(tool_name):
        return WorkspaceGuardResult(
            allowed=False,
            reason=f"tool '{tool_name}' is not an allowlisted local file-edit tool",
        )

    candidates = _extract_path_candidates(arguments)
    if not candidates:
        return WorkspaceGuardResult(
            allowed=False,
            reason=f"no target path argument found for '{tool_name}'",
        )

    workspace_resolved = workspace_root.resolve()
    for raw_path in candidates:
        candidate = Path(raw_path)
        resolved = (
            candidate.resolve(strict=False)
            if candidate.is_absolute()
            else (workspace_resolved / candidate).resolve(strict=False)
        )
        if not resolved.is_relative_to(workspace_resolved):
            return WorkspaceGuardResult(
                allowed=False,
                reason=f"path '{raw_path}' escapes workspace '{workspace_resolved}'",
            )
        sensitive_reason = _is_sensitive_path(resolved, workspace_resolved)
        if sensitive_reason is not None:
            return WorkspaceGuardResult(
                allowed=False,
                reason=f"path '{raw_path}' targets {sensitive_reason}",
            )

    return WorkspaceGuardResult(
        allowed=True,
        reason=f"in-workspace edit allowed inside '{workspace_resolved}'",
    )
