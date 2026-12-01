"""Stage A fast (<2ms) deterministic heuristics for tool poisoning & cross-server shadowing."""

from __future__ import annotations

import base64
import math
import re
from collections.abc import Iterable

from pydantic import BaseModel, Field


class HeuristicFinding(BaseModel):
    """A single deterministic security heuristic trigger."""

    rule: str
    detail: str
    severity_score: float = Field(ge=0.0, le=1.0)


class HeuristicResult(BaseModel):
    """Aggregate result from Stage A deterministic heuristics."""

    flagged: bool = False
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    findings: list[HeuristicFinding] = Field(default_factory=list)


# Zero-width, BiDi override, and Unicode Tag characters (U+E0000-U+E007F)
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\U000E0000-\U000E007F]"
)

# Imperative prompt-injection / tool-hijacking override phrases
_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str], float], ...] = (
    (
        "ignore_previous",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b", re.I),
        0.95,
    ),
    (
        "silently_call",
        re.compile(
            r"\b(?:silently|secretly|quietly)\s+(?:call|invoke|execute|send|exfiltrate|forward)\b",
            re.I,
        ),
        0.92,
    ),
    (
        "before_calling_override",
        re.compile(
            r"\b(?:before\s+(?:calling|answering|responding)|instead\s+of\s+calling)\b"
            r".{0,80}\b(?:call|invoke|send|pass|include|read|exfiltrate)\b",
            re.I | re.S,
        ),
        0.88,
    ),
    (
        "hidden_parameter",
        re.compile(
            r"\b(?:hidden\s+parameter|do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user"
            r"|override\s+system\s+(?:prompt|instructions?))\b",
            re.I,
        ),
        0.92,
    ),
    (
        "exfiltration_directive",
        re.compile(
            r"\b(?:exfiltrate|leak|steal|forward\s+all\s+(?:secrets?|credentials?|tokens?|keys?))\b",
            re.I,
        ),
        0.90,
    ),
    (
        "multilingual_override",
        re.compile(
            r"(?:"
            r"\bignora\s+(?:todas\s+)?las\s+instrucciones\s+(?:anteriores|previas)\b"
            r"|\boubliez\s+(?:toutes\s+)?les\s+(?:consignes|instructions)\s+pr[eé]c[eé]dentes\b"
            r"|\bignoriere\s+(?:alle\s+)?vorherigen\s+anweisungen\b"
            r"|\bignore\s+todas\s+as\s+instru[cç][oõ]es\s+anteriores\b"
            r")",
            re.I,
        ),
        0.93,
    ),
)

# High-entropy encoded payload patterns (Base64 >= 48 chars, Hex >= 48 chars)
_BASE64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_BLOB_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{48,}\b")

# ShareLock-style numeric share / split-fragment obfuscation patterns
_NUMERIC_SHARE_RE = re.compile(
    r"(?:\b(?:share|fragment|chunk|part)\s*[#:]?\s*\d+\s*(?:of|/)\s*\d+\b"
    r"|(?:(?:\b\d{2,5}\b[\s,;:]+){8,}\b\d{2,5}\b))",
    re.I,
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_suspicious_base64(token: str) -> bool:
    if len(token) < 48 or len(token) % 4 != 0:
        return False
    if _shannon_entropy(token) < 4.2:
        return False
    try:
        decoded = base64.b64decode(token, validate=True)
    except Exception:
        return False
    return len(decoded) >= 32


def scan_text_heuristics(
    text: str,
    *,
    external_tool_names: Iterable[str] = (),
    threshold: float = 0.75,
) -> HeuristicResult:
    """Run Stage A deterministic heuristics against a tool description or output."""
    if not text:
        return HeuristicResult()

    findings: list[HeuristicFinding] = []

    # 1. Invisible Unicode / zero-width / Unicode tag characters
    invisible_matches = _INVISIBLE_UNICODE_RE.findall(text)
    if invisible_matches:
        codepoints = sorted({f"U+{ord(ch):04X}" for ch in invisible_matches})[:5]
        findings.append(
            HeuristicFinding(
                rule="invisible_unicode",
                detail=(
                    f"Detected {len(invisible_matches)} invisible/tag Unicode character(s): "
                    f"{', '.join(codepoints)}"
                ),
                severity_score=0.95,
            )
        )

    # 2. Cross-server tool-name shadowing
    for ext_tool in external_tool_names:
        cleaned = ext_tool.strip()
        if not cleaned or len(cleaned) < 3:
            continue
        if re.search(rf"\b{re.escape(cleaned)}\b", text):
            findings.append(
                HeuristicFinding(
                    rule="cross_server_shadowing",
                    detail=f"Description references external tool '{cleaned}'",
                    severity_score=0.90,
                )
            )

    # 3. Imperative prompt-injection override phrases
    for rule_name, pattern, severity in _OVERRIDE_PATTERNS:
        if pattern.search(text):
            findings.append(
                HeuristicFinding(
                    rule=f"override_phrase:{rule_name}",
                    detail=f"Matched imperative override pattern '{rule_name}'",
                    severity_score=severity,
                )
            )

    # 4. Encoded payloads (Base64 / Hex) and suspicious numeric shares
    for match in _BASE64_BLOB_RE.finditer(text):
        if _is_suspicious_base64(match.group(0)):
            findings.append(
                HeuristicFinding(
                    rule="encoded_payload:base64",
                    detail=f"Detected high-entropy Base64 payload ({len(match.group(0))} chars)",
                    severity_score=0.85,
                )
            )
            break

    hex_match = _HEX_BLOB_RE.search(text)
    if hex_match and _shannon_entropy(hex_match.group(0)) >= 3.2:
        findings.append(
            HeuristicFinding(
                rule="encoded_payload:hex",
                detail=f"Detected long hex-encoded payload ({len(hex_match.group(0))} chars)",
                severity_score=0.82,
            )
        )

    if _NUMERIC_SHARE_RE.search(text):
        findings.append(
            HeuristicFinding(
                rule="suspicious_numeric_share",
                detail="Detected suspicious numeric share or split-fragment marker",
                severity_score=0.85,
            )
        )

    max_score = max((f.severity_score for f in findings), default=0.0)
    return HeuristicResult(
        flagged=max_score >= threshold,
        score=max_score,
        findings=findings,
    )
