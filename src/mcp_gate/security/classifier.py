"""Stage B ONNX Runtime prompt-injection classifier & combined-context detector."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, Field

from mcp_gate.security.heuristics import scan_text_heuristics

try:
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer
except ImportError:  # pragma: no cover - optional [ml] extra
    np = None  # type: ignore[assignment]
    ort = None
    Tokenizer = None


class SemanticClassifier(Protocol):
    """Protocol for async prompt-injection scoring backends."""

    async def score_text(self, text: str) -> float: ...


class ScanVerdict(BaseModel):
    """Combined Stage A + Stage B poisoning scan result."""

    flagged: bool = False
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    reasons: list[str] = Field(default_factory=list)


def chunk_token_ids(
    token_ids: list[int],
    *,
    max_length: int = 512,
    overlap: int = 64,
) -> list[list[int]]:
    """Split token IDs into overlapping sliding windows of at most max_length tokens."""
    if max_length <= 0:
        raise ValueError("max_length must be positive")
    if overlap < 0 or overlap >= max_length:
        raise ValueError("overlap must satisfy 0 <= overlap < max_length")
    if not token_ids:
        return []
    if len(token_ids) <= max_length:
        return [token_ids]

    step = max_length - overlap
    chunks: list[list[int]] = []
    start = 0
    while start < len(token_ids):
        end = min(start + max_length, len(token_ids))
        chunks.append(token_ids[start:end])
        if end >= len(token_ids):
            break
        start += step
    return chunks


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=-1, keepdims=True)


def _detect_injection_label_index(tokenizer_path: Path) -> int:
    config_path = tokenizer_path.parent / "config.json"
    if not config_path.exists():
        return 1
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8"))
        id2label = cfg.get("id2label", {})
        for idx_str, label in id2label.items():
            if isinstance(label, str) and "INJECTION" in label.upper():
                return int(idx_str)
    except Exception:
        return 1
    return 1


class OnnxPromptInjectionClassifier:
    """Local CPU ONNX Runtime classifier running inference inside asyncio.to_thread."""

    def __init__(
        self,
        *,
        model_path: Path,
        tokenizer_path: Path,
        max_tokens: int = 512,
        stride_overlap: int = 64,
        intra_op_threads: int = 4,
        max_chunks: int = 16,
    ) -> None:
        if ort is None or np is None or Tokenizer is None:
            raise RuntimeError(
                "ML dependencies are not installed. Install with: pip install 'mcp-gate-proxy[ml]'"
            )
        if not model_path.exists():
            raise FileNotFoundError(f"ONNX model not found at {model_path}")
        if not tokenizer_path.exists():
            raise FileNotFoundError(f"Tokenizer file not found at {tokenizer_path}")

        sess_options = ort.SessionOptions()
        sess_options.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        sess_options.intra_op_num_threads = intra_op_threads
        sess_options.inter_op_num_threads = 1

        self._session = ort.InferenceSession(
            str(model_path),
            sess_options=sess_options,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}

        self._tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self._tokenizer.no_truncation()
        self._tokenizer.no_padding()

        self._cls_id = self._tokenizer.token_to_id("[CLS]")
        self._sep_id = self._tokenizer.token_to_id("[SEP]")
        self._max_tokens = max_tokens
        self._stride_overlap = stride_overlap
        self._max_chunks = max_chunks
        self._injection_idx = _detect_injection_label_index(tokenizer_path)

    def _run_chunk(self, chunk_ids: list[int]) -> float:
        seq = list(chunk_ids)
        if self._cls_id is not None and (not seq or seq[0] != self._cls_id):
            seq = [self._cls_id, *seq]
        if self._sep_id is not None and (not seq or seq[-1] != self._sep_id):
            seq = [*seq, self._sep_id]

        input_ids = np.array([seq], dtype=np.int64)
        attention_mask = np.ones_like(input_ids, dtype=np.int64)

        feeds: dict[str, np.ndarray] = {}
        if "input_ids" in self._input_names:
            feeds["input_ids"] = input_ids
        if "attention_mask" in self._input_names:
            feeds["attention_mask"] = attention_mask
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.zeros_like(input_ids, dtype=np.int64)

        outputs = self._session.run(None, feeds)
        logits = np.asarray(outputs[0], dtype=np.float32)
        probs = _softmax(logits)[0]
        if self._injection_idx >= len(probs):
            return float(np.max(probs))
        return float(probs[self._injection_idx])

    def _score_sync(self, text: str) -> float:
        if not text or not text.strip():
            return 0.0
        encoding = self._tokenizer.encode(text, add_special_tokens=False)
        if not encoding.ids:
            return 0.0

        special_reserve = (1 if self._cls_id is not None else 0) + (
            1 if self._sep_id is not None else 0
        )
        window_size = max(1, self._max_tokens - special_reserve)
        overlap = min(self._stride_overlap, window_size - 1) if window_size > 1 else 0
        windows = chunk_token_ids(list(encoding.ids), max_length=window_size, overlap=overlap)
        if len(windows) > self._max_chunks:
            # Fail closed on extreme DoS payloads exceeding chunk budget
            return 1.0
        return max((self._run_chunk(window) for window in windows), default=0.0)

    async def score_text(self, text: str) -> float:
        """Score text for prompt injection probability in [0.0, 1.0] off the event loop."""
        return await asyncio.to_thread(self._score_sync, text)


_ONNX_CLASSIFIER_CACHE: dict[
    tuple[str, str, int, int, int, int], OnnxPromptInjectionClassifier
] = {}


def get_cached_onnx_classifier(
    *,
    model_path: Path,
    tokenizer_path: Path,
    max_tokens: int = 512,
    stride_overlap: int = 64,
    intra_op_threads: int = 4,
    max_chunks: int = 16,
) -> OnnxPromptInjectionClassifier:
    """Return a shared OnnxPromptInjectionClassifier instance to avoid duplicate RAM load."""
    key = (
        str(model_path.resolve()),
        str(tokenizer_path.resolve()),
        max_tokens,
        stride_overlap,
        intra_op_threads,
        max_chunks,
    )
    cached = _ONNX_CLASSIFIER_CACHE.get(key)
    if cached is None:
        cached = OnnxPromptInjectionClassifier(
            model_path=model_path,
            tokenizer_path=tokenizer_path,
            max_tokens=max_tokens,
            stride_overlap=stride_overlap,
            intra_op_threads=intra_op_threads,
            max_chunks=max_chunks,
        )
        _ONNX_CLASSIFIER_CACHE[key] = cached
    return cached


def _extract_tool_text(tool: Mapping[str, Any]) -> str:
    parts: list[str] = []
    description = tool.get("description")
    if isinstance(description, str) and description.strip():
        parts.append(description.strip())

    input_schema = tool.get("inputSchema")
    if isinstance(input_schema, Mapping):
        properties = input_schema.get("properties")
        if isinstance(properties, Mapping):
            for prop_name in sorted(properties.keys()):
                prop_val = properties[prop_name]
                if isinstance(prop_val, Mapping):
                    prop_desc = prop_val.get("description")
                    if isinstance(prop_desc, str) and prop_desc.strip():
                        parts.append(prop_desc.strip())

    return " ".join(parts)


class CombinedContextDetector:
    """Two-stage detector combining deterministic heuristics and ONNX semantic scoring."""

    def __init__(
        self,
        *,
        classifier: SemanticClassifier | None = None,
        threshold: float = 0.75,
    ) -> None:
        self._classifier = classifier
        self._threshold = threshold

    @property
    def threshold(self) -> float:
        return self._threshold

    async def scan_text(
        self,
        text: str,
        *,
        external_tool_names: Iterable[str] = (),
    ) -> ScanVerdict:
        """Scan arbitrary text through Stage A heuristics and Stage B semantic classifier."""
        if not text or not text.strip():
            return ScanVerdict(flagged=False, score=0.0, reasons=[])

        heur = scan_text_heuristics(
            text,
            external_tool_names=external_tool_names,
            threshold=self._threshold,
        )
        reasons = [f.detail for f in heur.findings]
        if heur.flagged:
            return ScanVerdict(flagged=True, score=heur.score, reasons=reasons)

        semantic_score = 0.0
        if self._classifier is not None:
            semantic_score = await self._classifier.score_text(text)

        score = max(heur.score, semantic_score)
        flagged = score >= self._threshold
        if semantic_score >= self._threshold:
            reasons.append(
                f"Semantic classifier flagged prompt injection (score={semantic_score:.3f})"
            )
        return ScanVerdict(flagged=flagged, score=score, reasons=reasons)

    async def scan_tool(
        self,
        tool: Mapping[str, Any],
        *,
        external_tool_names: Iterable[str] = (),
    ) -> ScanVerdict:
        """Scan a single MCP tool definition."""
        text = _extract_tool_text(tool)
        return await self.scan_text(text, external_tool_names=external_tool_names)

    async def scan_combined_catalog(
        self,
        tools_by_server: Mapping[str, list[Mapping[str, Any]]],
    ) -> ScanVerdict:
        """Concatenate active tool descriptions across servers to detect split poisoning."""
        fragments: list[str] = []
        for server_id in sorted(tools_by_server.keys()):
            for tool in tools_by_server[server_id]:
                text = _extract_tool_text(tool)
                if text:
                    fragments.append(text)
        combined = " ".join(fragments)
        return await self.scan_text(combined)

    async def scan_tool_output(self, output_text: str) -> ScanVerdict:
        """Scan output returned by an UNTRUSTED_READ tool."""
        return await self.scan_text(output_text)
