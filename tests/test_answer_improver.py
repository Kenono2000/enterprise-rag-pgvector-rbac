"""Offline tests for app/rag/answer_improver.py."""


from app.rag.answer_improver import improve_answer, improve_answer_to_threshold

PHILIPPIANS_TEXT = (
    "Not that I speak in regard to need, for I have learned in whatever state "
    "I am, to be content."
)
PETER_245_TEXT = (
    "Coming to Him as to a living stone, rejected indeed by men, but chosen by "
    "God and precious, you also, as living stones, are being built up a "
    "spiritual house."
)
PETER_11819_TEXT = (
    "knowing that you were not redeemed with corruptible things, like silver "
    "or gold, from your aimless conduct received by tradition from your "
    "fathers, but with the precious blood of Christ, as of a lamb without "
    "blemish and without spot."
)

CHUNKS = [
    {
        "title": "Philippians",
        "content": PHILIPPIANS_TEXT,
        "chunk_index": 0,
    },
    {
        "title": "1 Peter",
        "content": PETER_245_TEXT,
        "chunk_index": 0,
    },
    {
        "title": "1 Peter",
        "content": PETER_11819_TEXT,
        "chunk_index": 1,
    },
]


def test_plumbing_language_is_scrubbed():
    answer = "The prayer in the context shows that God hears you."
    result = improve_answer(answer, [], prompt="what does prayer do?")
    assert result.plumbing_scrubbed >= 1
    assert "in the context" not in result.improved
    assert result.score_after > result.score_before


def test_non_verbatim_quote_is_demoted():
    answer = (
        'He said, "I am not saying this because I am in need, for I have '
        'learned to be content whatever the circumstances."'
    )
    result = improve_answer(answer, CHUNKS, prompt="contentment")
    assert result.quotes_demoted >= 1
    assert "whatever the circumstances" in result.improved
    assert '"I am not saying this because I am in need' not in result.improved


def test_verbatim_quote_gets_citation():
    answer = f'He wrote, "{PHILIPPIANS_TEXT}"'
    result = improve_answer(answer, CHUNKS, prompt="contentment")
    assert result.citations_added >= 1
    assert "[Doc: Philippians, Chunk 0]" in result.improved


def test_unterminated_quote_is_closed():
    answer = 'He said "God is near.'
    result = improve_answer(answer, [], prompt="god")
    assert result.improved.rstrip().endswith('"') or result.improved.count('"') % 2 == 0


def test_care_note_appended_for_distress():
    answer = "God loves you and values you."
    result = improve_answer(
        answer, [], prompt="i am hated by many people, i feel very worthless."
    )
    assert result.care_note_appended
    assert "trusted friend" in result.improved


def test_no_citation_deficit_when_citations_present():
    answer = 'God is near [Doc: Psalm, Chunk 0].'
    result = improve_answer(answer, CHUNKS, prompt="god")
    assert "No inline" not in " ".join(result.needs_regeneration)


def test_score_raises_after_improvement():
    answer = 'The context shows "whatever the circumstances" is the verse.'
    result = improve_answer(answer, CHUNKS, prompt="contentment")
    assert result.score_after > result.score_before


def test_improve_to_threshold_flags_regeneration():
    answer = "God is near and loves you."
    result = improve_answer_to_threshold(answer, CHUNKS, prompt="god", threshold=0.90)
    assert result.needs_regeneration


def test_improve_to_threshold_passes_when_good():
    answer = (
        f'He wrote, "{PHILIPPIANS_TEXT}" [Doc: Philippians, Chunk 0]'
    )
    result = improve_answer_to_threshold(answer, CHUNKS, prompt="contentment", threshold=0.90)
    assert result.score_after >= 0.90
    assert not result.needs_regeneration
