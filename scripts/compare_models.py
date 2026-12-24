"""
scripts/compare_models.py
-------------------------
Offline A/B comparison harness for evaluating candidate LLM chat models on
identical RBAC-filtered context chunks using RAGTriadEvaluator, latency, and token usage.

Usage:
    python -m scripts.compare_models --model-a gpt-5-mini --model-b gemini-3.8-flash
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List

from app.db.llm import chat_completion_with_usage
from app.rag.evaluator import RAGTriadEvaluator

DEFAULT_CASES: List[Dict[str, Any]] = [
    {
        "id": "rbac-engineer-pgvector",
        "question": "How does zero-trust RBAC filtering work in pgvector?",
        "context_chunks": [
            {
                "title": "Zero-Trust RBAC Architecture",
                "content": (
                    "User roles are extracted from verified JWT claims and passed directly "
                    "into the PostgreSQL pgvector WHERE clause using a GIN-indexed array overlap "
                    "operator (&&) before cosine similarity ranking."
                ),
                "similarity": 0.92,
            }
        ],
    },
    {
        "id": "rbac-finance-audit",
        "question": "What happens when a caller has no authorized roles?",
        "context_chunks": [
            {
                "title": "Empty-Role Short-Circuit",
                "content": (
                    "If the sanitized role list is empty, the retrieval path short-circuits "
                    "immediately and returns zero rows without querying the vector index."
                ),
                "similarity": 0.89,
            }
        ],
    },
]


def _build_prompt(question: str, context_chunks: List[Dict[str, Any]]) -> str:
    context_text = "\n\n".join(
        f"[{c.get('title', 'Doc')}]: {c.get('content', '')}" for c in context_chunks
    )
    return (
        "Answer the question using ONLY the provided context.\n\n"
        f"Context:\n{context_text}\n\n"
        f"Question: {question}"
    )


async def evaluate_model_on_cases(model: str, cases: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Run all evaluation cases against a single model and aggregate metrics."""
    results: List[Dict[str, Any]] = []
    for case in cases:
        prompt = _build_prompt(case["question"], case["context_chunks"])
        t0 = time.perf_counter()
        raw_answer, usage = await chat_completion_with_usage(prompt, model=model)
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)
        _, triad_score, gate_blocked = RAGTriadEvaluator.enforce_grounding_gate(
            question=case["question"],
            answer=raw_answer,
            context_chunks=case["context_chunks"],
        )
        results.append(
            {
                "case_id": case["id"],
                "status": "GATE_BLOCKED" if gate_blocked else triad_score.status,
                "gate_blocked": gate_blocked,
                "composite_score": triad_score.composite_score,
                "faithfulness": triad_score.faithfulness,
                "duration_ms": duration_ms,
                "prompt_tokens": usage["prompt_tokens"],
                "completion_tokens": usage["completion_tokens"],
            }
        )

    n = max(len(results), 1)
    return {
        "model": model,
        "cases": len(results),
        "pass_rate": round(sum(1 for r in results if r["status"] == "PASS") / n, 3),
        "gate_blocked_rate": round(sum(1 for r in results if r["gate_blocked"]) / n, 3),
        "avg_composite": round(sum(r["composite_score"] for r in results) / n, 3),
        "avg_faithfulness": round(sum(r["faithfulness"] for r in results) / n, 3),
        "avg_duration_ms": round(sum(r["duration_ms"] for r in results) / n, 2),
        "total_tokens": sum(r["prompt_tokens"] + r["completion_tokens"] for r in results),
        "details": results,
    }


def format_markdown_report(summary_a: Dict[str, Any], summary_b: Dict[str, Any]) -> str:
    """Format a side-by-side Markdown comparison table."""
    lines = [
        (
            "| Metric | Model A (`"
            + summary_a["model"]
            + "`) | Model B (`"
            + summary_b["model"]
            + "`) |"
        ),
        "| :--- | ---: | ---: |",
        f"| Cases | {summary_a['cases']} | {summary_b['cases']} |",
        f"| Pass Rate | {summary_a['pass_rate']:.1%} | {summary_b['pass_rate']:.1%} |",
        f"| Gate-Blocked Rate | {summary_a['gate_blocked_rate']:.1%} | "
        f"{summary_b['gate_blocked_rate']:.1%} |",
        f"| Avg Faithfulness | {summary_a['avg_faithfulness']:.3f} | "
        f"{summary_b['avg_faithfulness']:.3f} |",
        f"| Avg Composite | {summary_a['avg_composite']:.3f} | {summary_b['avg_composite']:.3f} |",
        f"| Avg Latency (ms) | {summary_a['avg_duration_ms']:.2f} | "
        f"{summary_b['avg_duration_ms']:.2f} |",
        f"| Total Tokens | {summary_a['total_tokens']} | {summary_b['total_tokens']} |",
    ]
    return "\n".join(lines)


async def main() -> None:
    parser = argparse.ArgumentParser(description="Compare two LLM models on RAG Triad metrics.")
    parser.add_argument(
        "--model-a",
        default=(os.getenv("LLM_CHAT_MODEL") or "").strip() or None,
        help="Baseline model name (default: $LLM_CHAT_MODEL)",
    )
    parser.add_argument(
        "--model-b",
        default=(os.getenv("LLM_COMPARE_MODEL") or "").strip() or None,
        help="Candidate model name (default: $LLM_COMPARE_MODEL)",
    )
    parser.add_argument("--cases-json", default="", help="Optional path to JSON list of eval cases")
    parser.add_argument(
        "--output-json",
        default="",
        help="Optional path to write detailed JSON report"
    )
    args = parser.parse_args()
    if not args.model_a or not args.model_b:
        parser.error(
            "Provide --model-a/--model-b or set LLM_CHAT_MODEL/LLM_COMPARE_MODEL in .env."
        )

    cases = DEFAULT_CASES
    if args.cases_json:
        cases = json.loads(Path(args.cases_json).read_text(encoding="utf-8"))

    summary_a, summary_b = await asyncio.gather(
        evaluate_model_on_cases(args.model_a, cases),
        evaluate_model_on_cases(args.model_b, cases),
    )
    print(format_markdown_report(summary_a, summary_b))

    if args.output_json:
        Path(args.output_json).write_text(
            json.dumps({"model_a": summary_a, "model_b": summary_b}, indent=2),
            encoding="utf-8",
        )


if __name__ == "__main__":
    asyncio.run(main())
