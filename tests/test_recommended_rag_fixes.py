"""Regression tests for the recommended RAG quality fixes.

Covers: theme-aware scripture selection (no forced unrelated verse), citation
requirements in the scripture directive, expanded distress detection for
ruin/mistake language, and the human-support care note.
"""

import json
from pathlib import Path

import pytest

from app.rag.scripture import (
    MAX_FOCUSED_VERSE_WORDS,
    build_scripture_directive,
    focus_scripture_text,
    select_most_relevant_verse,
)
from app.services.governance_guard import (
    check_quoted_spans_verbatim,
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


EPHESIANS_LONG = _row(
    "Ephesians 2",
    '"As for you, you were dead in your transgressions and sins, in which you used '
    "to live when you followed the ways of this world and of the ruler of the kingdom "
    "of the air, the spirit who is now at work in those who are disobedient. All of us "
    "also lived among them at one time, gratifying the cravings of our flesh and "
    "following its desires and thoughts. Like the rest, we were by nature deserving of "
    "wrath. But because of his great love for us, God, who is rich in mercy, made us "
    'alive with Christ even when we were dead in transgressions—it is by grace you '
    'have been saved." (Ephesians 2:1-5).',
    0,
)
EPHESIANS_QUOTE = EPHESIANS_LONG["content"].split('"', 2)[1]


def test_distress_query_focuses_long_ephesians_passage_on_mercy_excerpt():
    best = select_most_relevant_verse(
        [EPHESIANS_LONG],
        "i have done so many mistakes and my life was ruined.",
    )
    assert best is not None
    assert best["ref"] == "Ephesians 2:1-5"
    assert best["excerpted"] is True
    assert "rich in mercy" in best["text"]
    assert "by grace you have been saved" in best["text"]
    assert "wrath" not in best["text"].lower()
    assert "disobedient" not in best["text"].lower()
    assert len(best["text"].split()) <= MAX_FOCUSED_VERSE_WORDS

    directive = build_scripture_directive(
        [EPHESIANS_LONG],
        "i have done so many mistakes and my life was ruined.",
    )
    assert "focused" in directive.lower()
    assert "do not expand" in directive.lower()
    assert "Ephesians 2:1-5" in directive
    assert "deserving of wrath" not in directive
    assert "[Doc: Ephesians 2, Chunk 0]" in directive


def test_focus_scripture_text_keeps_short_passages_unchanged():
    short = "The Lord is near to the brokenhearted"
    assert focus_scripture_text(short, "i feel broken") == short


def test_distress_answer_trims_long_shame_heavy_quote_and_adds_reference_and_citation():
    answer = (
        "I’m sorry you are carrying so much pain. "
        f"“{EPHESIANS_QUOTE}”\n\n"
        "God is rich in mercy, and you do not have to carry this alone. Please reach "
        "out to a pastor, a trusted Christian friend, or a qualified counselor."
    )
    out, blocked = enforce_citation_policy(
        answer,
        [EPHESIANS_LONG],
        False,
        prompt="i have done so many mistakes and my life was ruined.",
    )
    assert not blocked
    assert "deserving of wrath" not in out.lower()
    assert "disobedient" not in out.lower()
    assert "rich in mercy" in out
    assert "Ephesians 2:1-5" in out
    assert "[Doc: Ephesians 2, Chunk 0]" in out
    assert check_quoted_spans_verbatim(out, [EPHESIANS_LONG]) == []


def test_quoted_scripture_without_reference_gets_reference_repaired():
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
        "“The sacrifices of God are a broken spirit; a broken and a contrite heart, "
        "O God, You will not despise.”"
    )
    out, blocked = enforce_citation_policy(
        answer, chunks, False, prompt="What does Psalm 51:17 mean?"
    )
    assert not blocked
    assert "[Doc: Psalm 51, Chunk 0]" in out
    assert "— Psalm 51:17" in out


def test_answer_improver_focuses_distress_quote_and_adds_reference():
    from app.rag.answer_improver import improve_answer

    answer = (
        f"“{EPHESIANS_QUOTE}” Please reach out to a pastor or counselor. "
        "You are not alone, and I am here for you."
    )
    result = improve_answer(
        answer,
        [EPHESIANS_LONG],
        prompt="i have done so many mistakes and my life was ruined.",
    )
    assert "deserving of wrath" not in result.improved.lower()
    assert "rich in mercy" in result.improved
    assert "Ephesians 2:1-5" in result.improved
    assert "[Doc: Ephesians 2, Chunk 0]" in result.improved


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
    assert "book chapter:verse reference" in base
    assert "book chapter:verse reference" in christian
    assert "roughly 45 words or fewer" in base
    assert "roughly 45 words or fewer" in christian
    assert "mercy/grace-focused" in base
    assert "mercy/grace-focused" in christian
    assert "never expand" in base
    assert "do not expand" in christian
