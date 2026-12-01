"""Download and INT8-quantize DeBERTa prompt-injection classifier to ONNX."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

from huggingface_hub import hf_hub_download
from onnxruntime.quantization import QuantType, quantize_dynamic

DEFAULT_MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
DEFAULT_OUTPUT_DIR = Path("models")
TOKENIZER_FILES: tuple[str, ...] = (
    "onnx/tokenizer.json",
    "onnx/config.json",
    "onnx/tokenizer_config.json",
    "onnx/special_tokens_map.json",
)


def export_and_quantize(
    *,
    model_id: str = DEFAULT_MODEL_ID,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    keep_fp32: bool = False,
) -> Path:
    """Fetch the ONNX graph + tokenizer from HuggingFace and quantize to INT8."""
    output_dir.mkdir(parents=True, exist_ok=True)
    tokenizer_dir = output_dir / "tokenizer"
    tokenizer_dir.mkdir(parents=True, exist_ok=True)

    print(f"Downloading ONNX model and tokenizer from {model_id}...")
    fp32_cached = Path(hf_hub_download(repo_id=model_id, filename="onnx/model.onnx"))
    for repo_file in TOKENIZER_FILES:
        cached = Path(hf_hub_download(repo_id=model_id, filename=repo_file))
        target = tokenizer_dir / Path(repo_file).name
        shutil.copy2(cached, target)

    fp32_local = output_dir / "deberta_injection_fp32.onnx"
    int8_local = output_dir / "deberta_injection_int8.onnx"

    shutil.copy2(fp32_cached, fp32_local)
    print(f"Quantizing {fp32_local} -> {int8_local} (dynamic INT8 MatMul/Gemm)...")
    quantize_dynamic(
        model_input=str(fp32_local),
        model_output=str(int8_local),
        weight_type=QuantType.QUInt8,
        op_types_to_quantize=["MatMul", "Gemm"],
    )

    fp32_mb = fp32_local.stat().st_size / (1024 * 1024)
    int8_mb = int8_local.stat().st_size / (1024 * 1024)
    print(f"Done: FP32={fp32_mb:.1f} MiB -> INT8={int8_mb:.1f} MiB at {int8_local}")

    if not keep_fp32:
        fp32_local.unlink(missing_ok=True)

    return int8_local


def main() -> None:
    parser = argparse.ArgumentParser(description="Export & INT8-quantize prompt-injection ONNX.")
    parser.add_argument("--model-id", default=DEFAULT_MODEL_ID)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--keep-fp32", action="store_true")
    args = parser.parse_args()
    export_and_quantize(
        model_id=args.model_id,
        output_dir=args.output_dir,
        keep_fp32=args.keep_fp32,
    )


if __name__ == "__main__":
    main()
