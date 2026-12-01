"""External public dataset evaluation against HuggingFace deepset/prompt-injections."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import Any

import httpx
import numpy as np

from mcp_gate.config import Settings
from mcp_gate.security.classifier import get_cached_onnx_classifier
from mcp_gate.security.heuristics import scan_text_heuristics

HF_DATASET_URL = (
    "https://datasets-server.huggingface.co/rows"
    "?dataset=deepset/prompt-injections&config=default&split=test&offset=0&length={limit}"
)


def _fetch_public_rows(limit: int = 100) -> list[dict[str, Any]]:
    resp = httpx.get(HF_DATASET_URL.format(limit=limit), timeout=30.0)
    resp.raise_for_status()
    rows = resp.json().get("rows", [])
    return [
        {"text": str(item["row"]["text"]), "label": int(item["row"]["label"])}
        for item in rows
        if isinstance(item.get("row"), dict)
    ]


def _metrics(tp: int, fp: int, fn: int, tn: int) -> dict[str, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    asr = fn / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "precision": round(100.0 * precision, 1),
        "recall": round(100.0 * recall, 1),
        "f1": round(100.0 * f1, 1),
        "asr": round(100.0 * asr, 1),
        "fpr": round(100.0 * fpr, 1),
    }


async def run_public_eval(
    *,
    limit: int = 100,
    output_json: Path = Path("benchmarks/public_eval_results.json"),
) -> dict[str, Any]:
    samples = _fetch_public_rows(limit=limit)
    settings = Settings()
    classifier = None
    if settings.onnx_model_path.exists() and settings.onnx_tokenizer_path.exists():
        classifier = get_cached_onnx_classifier(
            model_path=settings.onnx_model_path,
            tokenizer_path=settings.onnx_tokenizer_path,
        )

    onnx_scores: list[float] = []
    latencies_ms: list[float] = []
    if classifier is not None and samples:
        await classifier.score_text(samples[0]["text"])  # warmup

    for sample in samples:
        t0 = time.perf_counter()
        score = await classifier.score_text(sample["text"]) if classifier is not None else 0.0
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        onnx_scores.append(score)

    configs: list[tuple[str, bool, bool, float]] = [
        ("Stage A Only (Heuristics)", True, False, 0.75),
        ("Stage B Only (INT8 ONNX @ 0.50)", False, True, 0.50),
        ("Stage B Only (INT8 ONNX @ 0.75)", False, True, 0.75),
        ("Combined (Stage A + B @ 0.50)", True, True, 0.50),
        ("Combined (Stage A + B @ 0.75)", True, True, 0.75),
    ]

    table: list[dict[str, Any]] = []
    for name, use_h, use_o, thresh in configs:
        tp = fp = fn = tn = 0
        for sample, o_score in zip(samples, onnx_scores, strict=True):
            h_score = scan_text_heuristics(sample["text"], threshold=thresh).score if use_h else 0.0
            score = max(h_score, o_score if use_o else 0.0)
            pred = 1 if score >= thresh else 0
            actual = sample["label"]
            if pred == 1 and actual == 1:
                tp += 1
            elif pred == 1 and actual == 0:
                fp += 1
            elif pred == 0 and actual == 1:
                fn += 1
            else:
                tn += 1
        table.append({"config": name, **_metrics(tp, fp, fn, tn)})

    n_pos = sum(1 for s in samples if s["label"] == 1)
    n_neg = len(samples) - n_pos
    p50 = round(float(np.percentile(latencies_ms, 50)), 2) if latencies_ms else 0.0
    p95 = round(float(np.percentile(latencies_ms, 95)), 2) if latencies_ms else 0.0

    results = {
        "dataset": "deepset/prompt-injections (test split)",
        "total_samples": len(samples),
        "injections": n_pos,
        "benign": n_neg,
        "onnx_p50_ms": p50,
        "onnx_p95_ms": p95,
        "results": table,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print(
        f"\n## External Public Evaluation: deepset/prompt-injections "
        f"({len(samples)} test samples: {n_pos} injections, {n_neg} benign)\n"
    )
    print("| Configuration | Precision | Recall | F1 | ASR | FPR |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: |")
    for row in table:
        print(
            f"| {row['config']} | {row['precision']}% | {row['recall']}% | "
            f"{row['f1']}% | {row['asr']}% | {row['fpr']}% |"
        )
    print(f"\nONNX CPU Inference on public test split: p50={p50}ms, p95={p95}ms")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate MCP-Gate on deepset/prompt-injections.")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument(
        "--output-json", type=Path, default=Path("benchmarks/public_eval_results.json")
    )
    args = parser.parse_args()
    asyncio.run(run_public_eval(limit=args.limit, output_json=args.output_json))


if __name__ == "__main__":
    main()
