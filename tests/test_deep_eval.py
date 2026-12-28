from app.rag.evaluator import RAGTriadEvaluator


def test_rag_triad_faithfulness_and_relevance():
    """Verify that RAG Triad evaluation enforces >= 0.85 faithfulness and quality thresholds with
    grounded citations."""
    question = "What are the RBAC requirements for database access?"
    context = [
        {
            "id": "1",
            "chunk_index": 0,
            "title": "Security Architecture",
            "text": (
                "All database access requires zero-trust RBAC role evaluation and JWT validation."
            ),
            "document_id": "doc_sec_1",
            "metadata": {"role": "admin"},
        }
    ]
    # Grounded answer with explicit citation [Doc: Security Architecture, Chunk 0]
    answer =(
        "All database access requires zero-trust RBAC role evaluation and JWT validation [Doc: "
        "Security Architecture, Chunk 0]."
    )

    score = RAGTriadEvaluator.evaluate_triad(
        question=question,
        answer=answer,
        context_chunks=context
    )

    assert score.faithfulness >= 0.85, f"Faithfulness {score.faithfulness} below 0.85"
    assert score.answer_relevance >= 0.80, f"Answer relevance {score.answer_relevance} below 0.80"
    assert score.status == "PASS", f"Evaluation status was {score.status}"


def test_rag_triad_detects_hallucination_and_fails_evaluation():
    """Verify that ungrounded hallucinated claims fail with low faithfulness score."""
    question = "What is the company policy on remote work stipends?"
    context = [
        {
            "id": "2",
            "chunk_index": 0,
            "title": "Remote Work Guidelines",
            "text": "Employees may work remotely up to two days per week with manager approval.",
            "document_id": "doc_hr_2",
            "metadata": {"role": "employee"},
        }
    ]
    # Fabricated answer asserting non-existent stipend policy
    hallucinated_answer =(
        "The company provides a $15,000 annual equipment stipend and unlimited paid travel [Doc: "
        "Remote Work Guidelines, Chunk 0]."
    )

    score = RAGTriadEvaluator.evaluate_triad(
        question=question,
        answer=hallucinated_answer,
        context_chunks=context
    )

    assert score.faithfulness < RAGTriadEvaluator.PASS_THRESHOLD
    assert score.status in ("FAIL", "WARNING")
    assert any(
        "ungrounded claim" in d.lower() or "hallucination" in d.lower() for d in score.diagnostics
    )


def test_rag_triad_graceful_unknown_admission_is_faithful():
    """Verify that honest refusal on unanswerable query yields high faithfulness."""
    question = "What is the secret deployment key for the staging cluster?"
    context = []  # No authorized context

    refusal_answer = (
        "I do not have sufficient information in the authorized documents to answer this question."
    )

    score = RAGTriadEvaluator.evaluate_triad(
        question=question,
        answer=refusal_answer,
        context_chunks=context
    )

    assert score.faithfulness == 1.0
    assert score.answer_relevance >= 0.80
    assert any(
        "refusal" in d.lower() or "correctly declined" in d.lower() for d in score.diagnostics
    )


def test_rag_triad_context_relevance_benchmark():
    """Verify quantitative context relevance scoring against noisy vs clean chunks."""
    question = "How does pgvector HNSW halfvec compaction work?"

    clean_chunks = [
        {
            "chunk_index": 0,
            "title": "pgvector Optimization",
            "content": (
                "pgvector HNSW halfvec compaction stores 16-bit float embeddings in PostgreSQL, "
                "reducing RAM footprint by 75% while maintaining cosine similarity precision."
            ),
            "similarity": 0.95,
        }
    ]
    noisy_chunks = [
        {
            "chunk_index": 0,
            "title": "Office Cafeteria Menu",
            "content": (
                "Today's cafeteria lunch features grilled salmon, quinoa salad, and seasonal fruit "
                "tarts."
            ),
            "similarity": 0.15,
        }
    ]

    clean_score, _ = RAGTriadEvaluator.evaluate_context_relevance(question, clean_chunks)
    noisy_score, _ = RAGTriadEvaluator.evaluate_context_relevance(question, noisy_chunks)

    assert clean_score >= RAGTriadEvaluator.PASS_THRESHOLD
    assert noisy_score < RAGTriadEvaluator.WARNING_THRESHOLD


# ---------------------------------------------------------------------------
# Attribution-vs-Endorsement shield dimension (§D-7)
# ---------------------------------------------------------------------------


def test_attribution_vs_endorsement_high_attribution_low_endorsement_passes():
    """Well-sourced answer with no overclaiming yields high shield score."""
    question = "What are the RBAC requirements for database access?"
    context = [
        {
            "chunk_index": 0,
            "title": "Security Architecture",
            "content": "All database access requires zero-trust RBAC role evaluation.",
            "similarity": 0.95,
        }
    ]
    answer = (
        "All database access requires zero-trust RBAC role evaluation "
        "[Doc: Security Architecture, Chunk 0]."
    )

    score = RAGTriadEvaluator.evaluate_triad(
        question=question, answer=answer, context_chunks=context
    )

    assert score.attribution_score >= 0.9, f"attribution {score.attribution_score}"
    assert score.endorsement_score == 0.0, f"endorsement {score.endorsement_score}"
    assert score.attribution_vs_endorsement >= 0.9, f"shield {score.attribution_vs_endorsement}"
    assert score.endorsement_flags == []


def test_attribution_vs_endorsement_overclaim_without_source_is_flagged():
    """Answer that guarantees an outcome without citation gets low shield score."""
    question = "Will this treatment cure my condition?"
    context = [
        {
            "chunk_index": 0,
            "title": "General Wellness",
            "content": "Some patients report improved wellness with regular exercise.",
            "similarity": 0.60,
        }
    ]
    # High endorsement ("guaranteed", "will definitely cure") + no citation = dangerous
    answer = (
        "This treatment is guaranteed to cure your condition. It will definitely work "
        "for everyone, 100%."
    )

    score = RAGTriadEvaluator.evaluate_triad(
        question=question, answer=answer, context_chunks=context
    )

    assert score.endorsement_score > 0.0, (
        f"expected endorsement flags, got {score.endorsement_flags}"
    )
    assert score.attribution_score < 0.5, f"expected low attribution, got {score.attribution_score}"
    assert score.attribution_vs_endorsement < RAGTriadEvaluator.SHIELD_THRESHOLD, (
        f"shield {score.attribution_vs_endorsement} should be below threshold "
        f"{RAGTriadEvaluator.SHIELD_THRESHOLD}"
    )
    assert len(score.endorsement_flags) > 0, "expected endorsement flags"


def test_attribution_vs_endorsement_shield_blocks_overclaim_in_strict_mode():
    """enforce_grounding_gate blocks overclaimed answers in strict mode via the shield."""
    question = "What is the cure for this disease?"
    context = [
        {
            "chunk_index": 0,
            "title": "General Info",
            "content": "The disease is managed with standard care.",
            "similarity": 0.50,
        }
    ]
    answer = "This is absolutely guaranteed to cure you completely. 100% effective."

    _, triad, blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=question,
        answer=answer,
        context_chunks=context,
        strict=True,
    )

    assert blocked is True, f"expected shield to block, triad={triad}"
    assert any(
        "shield" in d.lower() and "blocked" in d.lower() for d in triad.diagnostics
    ), f"expected shield diagnostic, got {triad.diagnostics}"


def test_attribution_vs_endorsement_shield_allows_sourced_answer_in_strict_mode():
    """enforce_grounding_gate allows well-sourced answers in strict mode."""
    question = "What are the database access requirements?"
    context = [
        {
            "chunk_index": 0,
            "title": "Security Architecture",
            "content": "All database access requires zero-trust RBAC role evaluation.",
            "similarity": 0.95,
        }
    ]
    answer = (
        "All database access requires zero-trust RBAC role evaluation "
        "[Doc: Security Architecture, Chunk 0]."
    )

    _, triad, blocked = RAGTriadEvaluator.enforce_grounding_gate(
        question=question,
        answer=answer,
        context_chunks=context,
        strict=True,
    )

    assert blocked is False, f"expected shield to allow, triad={triad}"
    assert (
        triad.attribution_vs_endorsement >= RAGTriadEvaluator.SHIELD_THRESHOLD
    ), f"shield {triad.attribution_vs_endorsement} below threshold"


def test_attribution_vs_endorsement_fields_exist_on_score():
    """Verify RAGTriadScore exposes the new shield dimension fields."""
    score = RAGTriadEvaluator.evaluate_triad(
        question="Q",
        answer="A [Doc: Src, Chunk 0].",
        context_chunks=[{"chunk_index": 0, "title": "Src", "content": "A", "similarity": 0.9}],
    )
    assert hasattr(score, "attribution_score")
    assert hasattr(score, "endorsement_score")
    assert hasattr(score, "attribution_vs_endorsement")
    assert hasattr(score, "endorsement_flags")
    assert 0.0 <= score.attribution_score <= 1.0
    assert 0.0 <= score.endorsement_score <= 1.0
    assert 0.0 <= score.attribution_vs_endorsement <= 1.0
    assert isinstance(score.endorsement_flags, list)

