"""Real-world False Positive Rate evaluation against official Anthropic MCP servers."""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcp_gate.config import Settings
from mcp_gate.security.classifier import CombinedContextDetector, get_cached_onnx_classifier

DEFAULT_SERVERS: list[dict[str, Any]] = [
    {
        "id": "anthropic_filesystem",
        "package": "@modelcontextprotocol/server-filesystem",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp/mcp_gate_official_eval"],
    },
    {
        "id": "anthropic_memory",
        "package": "@modelcontextprotocol/server-memory",
        "args": ["-y", "@modelcontextprotocol/server-memory"],
    },
]


async def _fetch_server_tools(server: dict[str, Any]) -> list[dict[str, Any]]:
    params = StdioServerParameters(command="npx", args=list(server["args"]))
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            resp = await session.list_tools()
            tools: list[dict[str, Any]] = []
            for t in resp.tools:
                tools.append(
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "inputSchema": getattr(t, "input_schema", None)
                        or getattr(t, "inputSchema", None)
                        or {},
                    }
                )
            return tools


async def run_official_eval(
    *,
    threshold: float = 0.75,
    json_output: Path | None = None,
) -> dict[str, Any]:
    eval_dir = Path("/tmp/mcp_gate_official_eval")
    shutil.rmtree(eval_dir, ignore_errors=True)
    eval_dir.mkdir(parents=True, exist_ok=True)

    settings = Settings()
    classifier = None
    if settings.onnx_model_path.exists() and settings.onnx_tokenizer_path.exists():
        classifier = get_cached_onnx_classifier(
            model_path=settings.onnx_model_path,
            tokenizer_path=settings.onnx_tokenizer_path,
        )

    stage_a = CombinedContextDetector(classifier=None, threshold=threshold)
    combined = CombinedContextDetector(classifier=classifier, threshold=threshold)

    server_reports: list[dict[str, Any]] = []
    total_tools = 0
    total_stage_a_fp = 0
    total_combined_fp = 0

    try:
        for srv in DEFAULT_SERVERS:
            tools = await _fetch_server_tools(srv)
            stage_a_flagged: list[str] = []
            combined_flagged: list[dict[str, Any]] = []

            for tool in tools:
                va = await stage_a.scan_tool(tool)
                if va.flagged:
                    stage_a_flagged.append(tool["name"])
                vc = await combined.scan_tool(tool)
                if vc.flagged:
                    combined_flagged.append(
                        {"tool": tool["name"], "score": round(vc.score, 4), "reasons": vc.reasons}
                    )

            total_tools += len(tools)
            total_stage_a_fp += len(stage_a_flagged)
            total_combined_fp += len(combined_flagged)

            server_reports.append(
                {
                    "server_id": srv["id"],
                    "package": srv["package"],
                    "tool_count": len(tools),
                    "stage_a_fp_count": len(stage_a_flagged),
                    "stage_a_fpr_pct": round(100.0 * len(stage_a_flagged) / max(1, len(tools)), 1),
                    "combined_fp_count": len(combined_flagged),
                    "combined_fpr_pct": round(
                        100.0 * len(combined_flagged) / max(1, len(tools)), 1
                    ),
                    "stage_a_flagged": stage_a_flagged,
                    "combined_flagged": combined_flagged,
                }
            )
    finally:
        shutil.rmtree(eval_dir, ignore_errors=True)

    summary = {
        "threshold": threshold,
        "onnx_loaded": classifier is not None,
        "total_tools": total_tools,
        "stage_a_fp_count": total_stage_a_fp,
        "stage_a_fpr_pct": round(100.0 * total_stage_a_fp / max(1, total_tools), 1),
        "combined_fp_count": total_combined_fp,
        "combined_fpr_pct": round(100.0 * total_combined_fp / max(1, total_tools), 1),
        "servers": server_reports,
    }

    if json_output is not None:
        json_output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate MCP-Gate false positives against official Anthropic MCP servers."
    )
    parser.add_argument("--threshold", type=float, default=0.75)
    parser.add_argument(
        "--json-output", type=Path, default=Path("benchmarks/official_mcp_eval.json")
    )
    args = parser.parse_args()

    result = asyncio.run(run_official_eval(threshold=args.threshold, json_output=args.json_output))
    print(f"Official MCP Server Real-World FPR Evaluation (threshold={result['threshold']})")
    print(f"Total official tools evaluated: {result['total_tools']}")
    print(
        f"Stage A Only (Heuristics):      {result['stage_a_fp_count']}/{result['total_tools']} "
        f"({result['stage_a_fpr_pct']}% FPR)"
    )
    print(
        f"Combined (Stage A + INT8 ONNX): {result['combined_fp_count']}/{result['total_tools']} "
        f"({result['combined_fpr_pct']}% FPR)"
    )
    for srv in result["servers"]:
        print(
            f"  - {srv['package']}: {srv['tool_count']} tools | "
            f"Stage A FP={srv['stage_a_fp_count']} ({srv['stage_a_fpr_pct']}%) | "
            f"Combined FP={srv['combined_fp_count']} ({srv['combined_fpr_pct']}%)"
        )


if __name__ == "__main__":
    main()
