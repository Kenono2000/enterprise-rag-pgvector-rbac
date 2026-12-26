"""Regression tests for the recommended RAG quality fixes.

Covers: theme-aware scripture selection (no forced unrelated verse), citation
requirements in the scripture directive, expanded distress detection for
ruin/mistake language, and the human-support care note.
"""

import json
from pathlib import Path

import pytest

from app.rag.scripture import build_scripture_directive, select_most_relevant_verse
from app.services.governance_guard import (
    detect_distress_level,
    enforce_citation_policy,
    evaluate_rag_response,
)


def _row(title: str, content: str, idx: int = 0) -> dict:
    return {"title": title, "content": content, "chunk_index": idx}


COLOSSIANS = _row(
    "Colossians 3",
    '"Whatever you do, work heartily, as for the Lord and not for men" (Colossians 3:23).',
    0,
)
LAMENTATIONS = _row(
    "Lamentations 3",
    '"Through the Lord\'s mercies we are not consumed, because His compassions fail not. '
    'They are new every morning; great is Your faithfulness" (Lamentations 3:22-23).',
    1,
)
FIRST_JOHN = _row(
    "1 John 1",
    '"If we confess our sins, He is faithful and just to forgive us our sins and to '
    'cleanse us from all unrighteousness" (1 John 1:9).',
    2,
)


def test_guilt_query_selects_restoration_verse_over_unrelated_work_verse():
    best = select_most_relevant_verse(
        [COLOSSIANS, LAMENTATIONS, FIRST_JOHN],
        "i have done so many mistakes and my life was ruined.",
    )
    assert best is not None
    assert best["ref"] in {"Lamentations 3:22-23", "1 John 1:9"}
    assert best["ref"] != "Colossians 3:23"


def test_unrelated_verse_is_not_forced_when_question_has_tokens():
    best = select_most_relevant_verse(
        [COLOSSIANS], "i have done so many mistakes and my life was ruined."
    )
    assert best is None
    assert build_scripture_directive(
        [COLOSSIANS], "i have done so many mistakes and my life was ruined."
    ) == ""


def test_scripture_directive_requires_inline_citation_and_labels_inference():
    directive = build_scripture_directive(
        [LAMENTATIONS], "my life was ruined by my mistakes"
    )
    assert "[Doc: Lamentations 3, Chunk 1]" in directive
    assert "end of the sentence carrying the quotation" in directive
    assert "ungrounded" in directive.lower()


@pytest.mark.parametrize(
    "prompt",
    [
        "i have done so many mistakes and my life was ruined.",
        "my life was ruined",
        "I've ruined everything.",
        "I have ruined my life.",
        "I've messed up everything.",
        "I have messed up my life.",
        "I ruined it all.",
    ],
)
def test_ruin_and_mistake_language_triggers_distress(prompt):
    assert detect_distress_level(prompt) == "distress"


def test_ruin_query_receives_human_support_care_note():
    result = evaluate_rag_response(
        prompt="i have done so many mistakes and my life was ruined.",
        draft_answer="God's mercy is new every morning [Doc: Lamentations 3, Chunk 1].",
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is not None
    assert "pastor" in result.care_note.lower()
    assert "counselor" in result.care_note.lower()
    assert "trusted friend" in result.sanitized_text


def test_guilt_query_prefers_psalm_51_over_james_mercy_verse():
    james = _row(
        "James 2",
        '"mercy triumphs over judgment" (James 2:13).',
        0,
    )
    psalm = _row(
        "Psalm 51",
        '"The sacrifices of God are a broken spirit; a broken and a contrite heart, '
        'O God, You will not despise" (Psalm 51:17).',
        1,
    )
    best = select_most_relevant_verse(
        [james, psalm],
        "i have done so many mistakes and my life was ruined.",
    )
    assert best is not None
    assert best["ref"] == "Psalm 51:17"


def test_paraphrased_scripture_allusion_gets_citation():
    chunks = [
        {
            "title": "Psalm 51",
            "chunk_index": 0,
            "content": (
                '"The sacrifices of God are a broken spirit; a broken and a contrite '
                'heart, O God, You will not despise" (Psalm 51:17).'
            ),
        }
    ]
    answer = "A broken and contrite heart is not despised by God. You are not alone."
    out, blocked = enforce_citation_policy(answer, chunks, False)
    assert not blocked
    assert "A broken and contrite heart is not despised by God [Doc: Psalm 51, Chunk 0]." in out


def test_contradictory_encouragement_is_repaired():
    answer = (
        "It is not the end of the world to fail; what matters is not giving up "
        "and refusing to press on. You are not alone."
    )
    result = evaluate_rag_response(
        prompt="i have done so many mistakes and my life was ruined.",
        draft_answer=answer,
        authorized_chunks=[],
        check_groundedness=False,
    )
    assert "not giving up and refusing to press on" not in result.sanitized_text.lower()
    assert "not giving up and continuing to press on" in result.sanitized_text.lower()


def test_answer_improver_repairs_contradiction_and_cites_paraphrase():
    from app.rag.answer_improver import improve_answer

    chunks = [
        {
            "title": "Psalm 51",
            "chunk_index": 0,
            "content": (
                '"The sacrifices of God are a broken spirit; a broken and a contrite '
                'heart, O God, You will not despise" (Psalm 51:17).'
            ),
        }
    ]
    result = improve_answer(
        "A broken and contrite heart is not despised by God. What matters is not "
        "giving up and refusing to press on.",
        chunks,
        prompt="i have done so many mistakes and my life was ruined.",
    )
    assert "continuing to press on" in result.improved
    assert "[Doc: Psalm 51, Chunk 0]" in result.improved


def test_short_distress_answer_flagged_for_expansion():
    from app.rag.answer_improver import MIN_DISTRESS_ANSWER_WORDS, improve_answer

    answer = (
        "I’m so sorry you’re carrying that much pain. Please reach out to a pastor, "
        "a trusted Christian friend, or a qualified counselor. You are not alone."
    )
    result = improve_answer(
        answer, [], prompt="i have done so many mistakes and my life was ruined."
    )
    assert len(answer.split()) < MIN_DISTRESS_ANSWER_WORDS
    assert any("too brief" in item.lower() for item in result.needs_regeneration)
    assert result.score_after < 1.0


def test_developed_distress_answer_not_flagged_for_brevity():
    from app.rag.answer_improver import MIN_DISTRESS_ANSWER_WORDS, improve_answer

    sentence = (
        "You are not alone in this painful moment, and reaching out to a pastor, "
        "a trusted Christian friend, or a qualified counselor is a brave next step. "
    )
    answer = (sentence * 12).strip()
    assert len(answer.split()) >= MIN_DISTRESS_ANSWER_WORDS
    result = improve_answer(
        answer, [], prompt="i have done so many mistakes and my life was ruined."
    )
    assert not any("too brief" in item.lower() for item in result.needs_regeneration)


def test_enforce_citation_policy_repairs_verbatim_quote_citation():
    chunks = [
        {
            "title": "Psalm 51",
            "chunk_index": 0,
            "content": (
                '"The sacrifices of God are a broken spirit; a broken and a contrite '
                'heart, O God, You will not despise" (Psalm 51:17).'
            ),
        }
    ]
    answer = (
        "I’m sorry you’re carrying that pain. “The sacrifices of God are a broken spirit; "
        "a broken and a contrite heart, O God, You will not despise.” — Psalm 51:17"
    )
    out, blocked = enforce_citation_policy(answer, chunks, False)
    assert not blocked
    assert "[Doc: Psalm 51, Chunk 0]" in out
    assert "— Psalm 51:17" in out


def test_care_note_not_duplicated_when_answer_already_points_to_human_support():
    result = evaluate_rag_response(
        prompt="i have done so many mistakes and my life was ruined.",
        draft_answer=(
            "Please reach out to a pastor, a trusted Christian friend, or a qualified "
            "counselor - you do not have to carry this alone."
        ),
        authorized_chunks=[],
        domain=None,
        check_groundedness=False,
    )
    assert result.care_note is None
    assert result.sanitized_text.count("trusted friend") == 0
    assert "pastor" in result.sanitized_text.lower()


def test_answer_improver_does_not_duplicate_care_note():
    from app.rag.answer_improver import improve_answer

    answer = (
        "Please reach out today to a trusted friend, your pastor, or a qualified "
        "counselor. You are not alone."
    )
    result = improve_answer(
        answer, [], prompt="i have done so many mistakes and my life was ruined."
    )
    assert not result.care_note_appended
    assert result.improved.count("trusted friend") == 1


def test_prompts_include_citation_inference_and_human_support_guidance():
    prompts_path = Path(__file__).resolve().parents[1] / "agent" / "prompts.json"
    data = json.loads(prompts_path.read_text(encoding="utf-8"))
    base = data["grounding_system_prompt"]
    christian = data["audience_prompts"]["christian"]
    assert "verbatim" in base and "inline [Doc:" in base
    assert "general counsel" in base
    assert "pastor" in christian and "counselor" in christian
    assert "do not force an unrelated verse" in christian
    assert "character flaw" in base or "character flaw" in christian
    assert "Moses" in base and "Inference" in base
    assert "paraphrase, or allusion to Scripture" in base
    assert "double negatives" in base and "double negatives" in christian
    assert "200-300 words" in base and "200-300 words" in christian
    assert "4-6 short paragraphs" in base and "4-6 short" in christian
    assert "How are you feeling right now?" in christian
    assert "tell me more about what happened" in christian.lower()
    assert "I'm here for you" in christian
