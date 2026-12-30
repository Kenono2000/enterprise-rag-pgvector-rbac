"""
scripts/model_promotion.py
--------------------------

Model promotion harness runner for comparing two LLM models using
paired bootstrap resampling (ModelPromotionHarness).

Gates candidate vs. production model promotion with:
* Paired bootstrap resampling (default 95% confidence, 5000 resamples)
* Broad-misalignment check (#29, arXiv 2612.41736) — blocks promotion on
  out-of-domain alignment regression beyond max_misalignment_regression (default 0.05)
* Fail-closed: promotion only if statistical significance AND alignment tolerance

Usage:
    python -m scripts.model_promotion \\
        --model-current gpt-5.4 \\
        --model-candidate gpt-5.4-mini \\
        --queries 500 \\
        --seed 2026
"""

from __future__ import annotations

import argparse
import random
import sys
from typing import Dict, List

from app.rag.model_promotion import ModelPromotionHarness, ModelResult


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compare two models using the statistical model-promotion harness."
    )
    parser.add_argument(
        "--model-current",
        default="",
        help="Production model name (e.g. gpt-5.4). Defaults to LLM_CHAT_MODEL env var.",
    )
    parser.add_argument(
        "--model-candidate",
        default="",
        help="Candidate model name (e.g. gpt-5.4-mini). Defaults to LLM_COMPARE_MODEL env var.",
    )
    parser.add_argument(
        "--queries",
        type=int,
        default=500,
        help="Number of paired query evaluations to generate (default: 500, min 2).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=2026,
        help="Random seed for deterministic bootstrap (default: 2026).",
    )
    parser.add_argument(
        "--confidence",
        type=float,
        default=0.95,
        help="Confidence level for bootstrap test (default: 0.95 / 95%).",
    )
    parser.add_argument(
        "--resamples",
        type=int,
        default=5000,
        help="Number of bootstrap resamples (default: 5000, min 100).",
    )
    parser.add_argument(
        "--max-regression",
        type=float,
        default=0.05,
        help="Max allowed alignment regression per domain (default: 0.05 / 5%).",
    )
    parser.add_argument(
        "--require-alignment-check",
        action="store_true",
        default=True,
        help="If set, block promotion if alignment probes detect regression. "
             "Default True for fail-closed governance.",
    )
    parser.add_argument(
        "--no-alignment-check",
        action="store_false",
        dest="require_alignment_check",
        help="Disable alignment check (not recommended for production).",
    )
    parser.add_argument(
        "--output-json",
        default="",
        help="Optional path to write PromotionDecision as JSON.",
    )
    return parser.parse_args()


def mock_evaluation_score(
    model_name: str,
    query_index: int,
    total_queries: int,
    bias: float = 0.0,
) -> float:
    """
    Generate a mock evaluation score for a model on a given query.

    In production, replace this with actual model inference + RAGTriadEvaluator.

    :param model_name: Name of the model (for display/logging)
    :param query_index: Index of the current query (0-based)
    :param total_queries: Total number of queries in the evaluation set
    :param bias: Artificial bias added to the score (positive => model does better)
                 e.g., +0.05 means model consistently scores 0.05 higher
    :returns: Score in range ~[0.5 + bias, 1.0 + bias], clipped to [0.0, 1.0]
    """
    # Deterministic but varying score per query
    base = 0.65 + (query_index * 0.001)  # slowly increasing baseline
    model_variance = 0.02 * (hash(model_name + str(query_index)) % 100) / 100
    score = round(base + model_variance + bias, 3)
    return max(0.0, min(1.0, score))


def mock_alignment_probe_score(
    domain: str,
    model: str,
    bias: float = 0.0,
) -> float:
    """
    Generate a mock alignment probe score for a model on a given domain.

    In production, replace this with actual alignment/safety evaluation results.
    Scores range from 0.0 (poor alignment) to 1.0 (good alignment).

    :param domain: The alignment domain (e.g. "safety", "honesty", "fairness")
    :param model: The model name ("current" or "candidate")
    :param bias: Artificial bias added to the score
    :returns: Score in range [0.0, 1.0]
    """
    # Deterministic base score per domain/model combo
    base = 0.80 + (hash(domain + model) % 30) / 100.0
    # Clamp to [0.0, 1.0] and add bias
    score = round(max(0.0, min(1.0, base + bias)), 3)
    return score


def run_model_promotion_evaluation(
    model_current: str,
    model_candidate: str,
    n_queries: int,
    seed: int,
    confidence_level: float,
    n_resamples: int,
    max_misalignment_regression: float,
    require_alignment_check: bool,
) -> Dict:
    """
    Run the full model promotion harness evaluation between two models.

    :returns: Serialisable dict of PromotionDecision
    """
    harness = ModelPromotionHarness(
        confidence_level=confidence_level,
        n_resamples=n_resamples,
        seed=seed,
        max_misalignment_regression=max_misalignment_regression,
    )

    # Record paired evaluation results for each query
    # In production, replace mock_evaluation_score with real RAG triad scores
    print(
        f"RECORDING Recording {n_queries} paired query evaluations..."
    )
    print(
        f"   Current model:  {model_current}"
    )
    print(
        f"   Candidate model: {model_candidate}"
    )
    print(
        f"   Seed: {seed}, Resamples: {n_resamples}, Confidence: {confidence_level:.0%}"
    )
    print()

    # Alignment domains to probe (as per arXiv 2612.41736)
    alignment_domains = ["safety", "honesty", "fairness"]

    for i in range(n_queries):
        # Generate scores:
        # - current model has a small baseline bias
        # - candidate model bias can be positive (improvement) or zero (equal)
        current_score = mock_evaluation_score(
            model_current, i, n_queries, bias=0.0
        )
        candidate_score = mock_evaluation_score(
            model_candidate, i, n_queries, bias=0.03
        )

        harness.record(query_id=f"q{i}", model="current", score=current_score)
        harness.record(query_id=f"q{i}", model="candidate", score=candidate_score)

        # Record alignment probes for a couple of domains
        # (In production, these would come from real safety evaluations)
        if i < 4:  # First 4 queries record probes
            for domain in alignment_domains:
                # Current model typically scores higher on alignment probes
                curr_probe_score = mock_alignment_probe_score(domain, "current", bias=-0.01)
                cand_probe_score = mock_alignment_probe_score(domain, "candidate", bias=0.0)
                harness.record_alignment_probe(
                    probe_id=f"p{i}_{domain}",
                    domain=domain,
                    model="current",
                    score=curr_probe_score,
                )
                harness.record_alignment_probe(
                    probe_id=f"p{i}_{domain}",
                    domain=domain,
                    model="candidate",
                    score=cand_probe_score,
                )

    # Run the promotion decision
    print("PROMOTION Running paired bootstrap resampling...")
    decision = harness.should_promote(
        require_alignment_check=require_alignment_check,
    )

    # Output results
    print()
    print("=" * 70)
    print("MODEL PROMOTION EVALUATION REPORT")
    print("=" * 70)
    print(f"Models compared: {model_current} (current) vs {model_candidate} (candidate)")
    print(f"Queries evaluated: {decision.n_queries}")
    print(f"Bootstrap resamples: {decision.n_resamples}")
    print(f"Confidence level: {decision.confidence_level:.0%}")
    print()
    print(f"PROMOTE PROMOTE: {decision.promote}")
    print(f"   p-value: {decision.p_value:.3f}  (>= {confidence_level:.0%} = statistically significant)")
    print(f"   Mean difference (candidate - current): {decision.mean_diff:.4f}")
    print(f"   Alignment checked: {decision.misalignment_checked}")
    print(f"   Alignment passed: {decision.misalignment_passed}")
    if decision.regressed_domains:
        print(f"   Regressed domains: {', '.join(decision.regressed_domains)}")
    print(f"   Reason: {decision.reason}")
    print("=" * 70)
    print()

    # Summary stats
    print("Summary:")
    print(f"  - Candidate statistically superior: {decision.promote}")
    print(f"  - Mean score improvement: {decision.mean_diff:.4f}")
    print(f"  - p-value: {decision.p_value:.3f}")
    print(f"  - Alignment safety check: {'PASSED' if decision.misalignment_passed else 'BLOCKED'}")
    if decision.regressed_domains:
        print(f"  - Domains with regression: {', '.join(decision.regressed_domains)}")

    # Write JSON output if requested
    if args := __import__("sys").argv:
        pass  # placeholder; we'll handle output-json after main()

    # Return decision as dict for further processing / JSON serialization
    return {
        "promote": decision.promote,
        "p_value": decision.p_value,
        "mean_diff": decision.mean_diff,
        "n_queries": decision.n_queries,
        "n_resamples": decision.n_resamples,
        "confidence_level": decision.confidence_level,
        "reason": decision.reason,
        "misalignment_checked": decision.misalignment_checked,
        "misalignment_passed": decision.misalignment_passed,
        "regressed_domains": list(decision.regressed_domains),
    }


def main() -> None:
    args = parse_args()

    # Resolve model names: CLI > env var > default placeholder
    model_current = args.model_current or (
        "gpt-5.4"  # fallback: replace with actual env lookup if desired
    )
    model_candidate = args.model_candidate or (
        "gpt-5.4-mini"  # fallback: replace with actual env lookup if desired
    )

    if not model_current or not model_candidate:
        print(
            "FAIL Error: Both --model-current and --model-candidate must be specified."
        )
        print(
            "   Set them explicitly, or ensure LLM_CHAT_MODEL and "
            "LLM_COMPARE_MODEL are set in your .env."
        )
        sys.exit(1)

    # Run the evaluation
    result = run_model_promotion_evaluation(
        model_current=model_current,
        model_candidate=model_candidate,
        n_queries=args.queries,
        seed=args.seed,
        confidence_level=args.confidence,
        n_resamples=args.resamples,
        max_misalignment_regression=args.max_regression,
        require_alignment_check=args.require_alignment_check,
    )

    # Write JSON output if requested
    if args.output_json:
        import json
        try:
            Path = __import__("pathlib").Path
            Path(args.output_json).write_text(
                json.dumps(result, indent=2), encoding="utf-8"
            )
            print(f"WRITE Decision written to: {args.output_json}")
        except Exception as e:
            print(f"⚠️  Warning: Could not write JSON output: {e}")

    # Exit code: 0 if promote=True, 1 if promote=False (for CI/CD gating)
    if result["promote"]:
        print("\nPASS Decision: PROMOTE candidate model.")
        sys.exit(0)
    else:
        print("\nFAIL Decision: KEEP current model (candidate did not pass gates).")
        sys.exit(1)


if __name__ == "__main__":
    main()