"""
scripts/rbac_viz_lab.py
-----------------------
Interactive teaching lab for the repo's flagship security decision: **RBAC enforced inside
PostgreSQL, before vector ranking** (see README §3).

Run it (fixture data only - no database, no network, no live documents):

    python -m streamlit run scripts/rbac_viz_lab.py

What it shows
-------------
1. A deterministic synthetic corpus (7 roles x 8 chunks, seeded pseudo-embeddings projected
   to 2-D via SVD) colored by authorization scope for the selected roles.
2. The two retrieval strategies side by side for the same query:
   * ``prefilter_topk``  - WHERE allowed_roles ?| $roles  THEN  ORDER BY similarity LIMIT k
     (this repo's production path; mirrors migration/schema.sql semantics), and
   * ``postfilter_topk`` - rank everything globally, take top-k, THEN filter (the classic
     anti-pattern: unauthorized rows consume the k slots, producing *recall starvation* -
     authorized chunks exist but never surface).

   The app boots in the demo scenario (engineer caller + finance-aligned query) where
   starvation is maximal. Selecting every role makes both strategies necessarily agree -
   divergence is strictly a function of scope exclusion, and the UI says so instead of
   letting identical columns look like a broken demo.
3. Doctrine notes: jsonb_ops GIN indexes (why not jsonb_path_ops), empty-role short-circuit
   (fail-closed), FORCE RLS as defense-in-depth, and the halfvec/iterative-scan context.

The pure functions (corpus, projection, both rankings) are streamlit-free and unit-tested in
tests/test_viz_lab.py so the math stays verifiable headlessly.
"""

from __future__ import annotations

from typing import Any, Dict, List, Sequence, Tuple

import numpy as np

# ---------------------------------------------------------------------------
# Deterministic fixture corpus (never connects to a real database)
# ---------------------------------------------------------------------------

FIXTURE_SEED = 20261227
N_DIMS = 8

ROLES: Tuple[str, ...] = (
    "finance_executive",
    "compliance_auditor",
    "hr_manager",
    "executive",
    "engineer",
    "disciple",
    "admin",
)

_QUERY_PRESETS: Dict[str, str] = {
    "Quarterly earnings guardrails": "finance_executive",
    "Remote-work policy exceptions": "hr_manager",
    "Zero-trust retrieval rules": "engineer",
    "Audit evidence & log tamper checks": "compliance_auditor",
    "Pastoral care guidelines": "disciple",
}


def _role_centroids(seed: int = FIXTURE_SEED) -> Dict[str, np.ndarray]:
    """Seeded, run-stable topic centroid per role (unit-normalized)."""
    rng = np.random.default_rng(seed)
    return {role: np.asarray(v / np.linalg.norm(v)) for role, v in
            ((r, rng.standard_normal(N_DIMS)) for r in ROLES)}


def build_fixture_corpus(
    seed: int = FIXTURE_SEED, per_role: int = 8
) -> List[Dict[str, Any]]:
    """Deterministic synthetic corpus: each chunk orbits its owner role's centroid.

    Returns rows shaped like retrieval results: chunk_id, title, allowed_roles, embedding.
    """
    rng = np.random.default_rng(seed + 1)
    centroids = _role_centroids(seed)
    corpus: List[Dict[str, Any]] = []
    for role in ROLES:
        base = centroids[role]
        for i in range(per_role):
            noise = rng.standard_normal(N_DIMS) * 0.18
            vec = base + noise
            vec = vec / np.linalg.norm(vec)
            # ~15% of chunks are shared across two adjacent topics (mixed governance docs).
            allowed = [role]
            if i % 7 == 3:
                neighbor = ROLES[(ROLES.index(role) + 1) % len(ROLES)]
                allowed.append(neighbor)
            corpus.append(
                {
                    "chunk_id": f"{role[:3].upper()}-{i + 1:03d}",
                    "title": f"{role.replace('_', ' ').title()} reference {i + 1:02d}",
                    "allowed_roles": allowed,
                    "embedding": vec.tolist(),
                }
            )
    return corpus


def query_vector(preset: str, seed: int = FIXTURE_SEED) -> np.ndarray:
    """Seeded query embedding centered on the preset's role topic."""
    role = _QUERY_PRESETS[preset]
    rng = np.random.default_rng(seed + 2)
    base = _role_centroids(seed)[role]
    vec = base + rng.standard_normal(N_DIMS) * 0.08
    return np.asarray(vec / np.linalg.norm(vec))


def project_to_2d(embeddings: Sequence[Sequence[float]]) -> np.ndarray:
    """Deterministic PCA-style projection (mean-center + SVD; sign-fixed for stability)."""
    X = np.asarray(embeddings, dtype=float)
    Xc = X - X.mean(axis=0)
    _, _, Vt = np.linalg.svd(Xc, full_matrices=False)
    coords = Xc @ Vt[:2].T
    for axis in range(2):  # fix sign flips so plots are reproducible across runs
        idx = int(np.argmax(np.abs(coords[:, axis])))
        if coords[idx, axis] < 0:
            coords[:, axis] *= -1
    return coords


def _cosine(a: Sequence[float], b: np.ndarray) -> float:
    va = np.asarray(a, dtype=float)
    denom = float(np.linalg.norm(va) * np.linalg.norm(b))
    return float(va @ b / denom) if denom else 0.0


def _sanitize_roles(allowed_roles: Sequence[str], user_roles: Sequence[str]) -> bool:
    return bool(user_roles) and any(r in user_roles for r in allowed_roles)


def prefilter_topk(
    query_vec: np.ndarray,
    corpus: Sequence[Dict[str, Any]],
    user_roles: Sequence[str],
    k: int = 5,
) -> List[Dict[str, Any]]:
    """Production path: authorize FIRST (SQL WHERE), then rank, then LIMIT.

    Empty/invalid roles fail closed to [] without scanning (mirrors the empty-role
    short-circuit invariant pinned by tests/test_architectural_invariants.py).
    """
    if not user_roles:
        return []
    scored = [
        {"chunk": c, "similarity": _cosine(c["embedding"], query_vec)}
        for c in corpus
        if _sanitize_roles(c["allowed_roles"], user_roles)
    ]
    scored.sort(key=lambda item: item["similarity"], reverse=True)
    return [
        {**item["chunk"], "similarity": round(item["similarity"], 4)}
        for item in scored[:k]
    ]


def postfilter_topk(
    query_vec: np.ndarray,
    corpus: Sequence[Dict[str, Any]],
    user_roles: Sequence[str],
    k: int = 5,
) -> List[Dict[str, Any]]:
    """Anti-pattern demo: rank globally, take top-k, THEN drop unauthorized rows.

    Unauthorized chunks consume the k slots, so authorized results silently shrink -
    the recall-starvation failure mode that motivated in-DB pre-filtering.
    """
    if not user_roles:
        return []
    scored = sorted(
        (
            {"chunk": c, "similarity": _cosine(c["embedding"], query_vec)}
            for c in corpus
        ),
        key=lambda item: item["similarity"],
        reverse=True,
    )
    kept = [
        {**item["chunk"], "similarity": round(item["similarity"], 4)}
        for item in scored[:k]
        if _sanitize_roles(item["chunk"]["allowed_roles"], user_roles)
    ]
    return kept


def recall_comparison(
    preset: str,
    user_roles: Sequence[str],
    k: int = 5,
    corpus: Sequence[Dict[str, Any]] | None = None,
) -> Dict[str, Any]:
    """Side-by-side metrics for the UI and tests: starvation + missed authorized chunks."""
    rows = list(corpus) if corpus is not None else build_fixture_corpus()
    qvec = query_vector(preset)
    pre = prefilter_topk(qvec, rows, user_roles, k=k)
    post = postfilter_topk(qvec, rows, user_roles, k=k)
    pre_ids = {r["chunk_id"] for r in pre}
    post_ids = {r["chunk_id"] for r in post}
    return {
        "preset": preset,
        "roles": list(user_roles),
        "k": k,
        "pre_results": pre,
        "post_results": post,
        "pre_count": len(pre),
        "post_count": len(post),
        "missed_by_postfilter": sorted(pre_ids - post_ids),
        "wasted_slots": k - len(post),
    }


# ---------------------------------------------------------------------------
# Streamlit layer (lazy import keeps the pure core headless-testable)
# ---------------------------------------------------------------------------

_DOCTRINE_NOTES = """
**Why this matters (the production reality behind the toy above)**

- In PostgreSQL the pre-filter is `WHERE d.allowed_roles ?| $2::text[]` *before*
  `ORDER BY embedding <=> $1 LIMIT $3` - unauthorized rows never enter ranking, RAM, or the
  prompt (README §3). The GIN index must be `jsonb_ops`: `jsonb_path_ops` only accelerates
  containment (`@>`), not `?|`.
- Empty or unsanitizable roles short-circuit to `[]` **without touching the connection pool**
  (fail-closed invariant, pinned by architectural-invariant tests).
- Defense-in-depth: FORCE ROW LEVEL SECURITY re-applies the same predicate per statement via
  `app.current_user_roles` / `app.current_tenant_id` GUCs, even if application code forgets.
- Real vectors are `halfvec(1536)` (~50% RAM savings) under HNSW iterative scan; this lab uses
  a tiny seeded projection so the geometry stays reproducible offline.
"""


def _render() -> None:  # pragma: no cover - thin Streamlit glue
    import streamlit as st

    st.set_page_config(page_title="RBAC Retrieval Lab", page_icon="🛡️", layout="wide")
    st.title("🛡️ RBAC Retrieval Lab - pre-filter vs post-filter")
    st.caption(
        "Fixture-only teaching demo (synthetic corpus, no database/network). "
        "Mirrors the in-DB RBAC design documented in README §3."
    )

    with st.sidebar:
        st.header("Controls")
        selected_roles = st.multiselect(
            "Caller roles", list(ROLES), default=["engineer"], key="lab_roles"
        )
        k = st.slider("Top-k", min_value=3, max_value=10, value=5, key="lab_k")
        preset = st.selectbox("Query preset", list(_QUERY_PRESETS.keys()), key="lab_preset")
        def _load_demo_scenario() -> None:
            # on_click callbacks run BEFORE widget re-instantiation, which is the only
            # legal place to write widget-bound session_state keys.
            st.session_state["lab_roles"] = ["engineer"]
            st.session_state["lab_preset"] = "Quarterly earnings guardrails"
            st.session_state["lab_k"] = 5

        st.button(
            "Load demo scenario",
            help="Engineer caller + finance-aligned query: maximum starvation",
            on_click=_load_demo_scenario,
        )
        st.caption(
            "The two strategies diverge only as a function of **scope exclusion**: with "
            "every role selected, all chunks are authorized and pre-/post-filter trivially "
            "agree (that agreement is correct, not a bug). Restrict roles - or hit the demo "
            "button - to watch recall starvation appear."
        )
        st.markdown("---")
        st.markdown(_DOCTRINE_NOTES)

    corpus = build_fixture_corpus()
    coords = project_to_2d([c["embedding"] for c in corpus])

    authorized_mask = [
        bool(selected_roles) and any(r in selected_roles for r in c["allowed_roles"])
        for c in corpus
    ]
    import pandas as pd

    plot_df = pd.DataFrame(
        {
            "x": coords[:, 0],
            "y": coords[:, 1],
            "scope": ["authorized" if a else "out of scope" for a in authorized_mask],
            "chunk": [c["chunk_id"] for c in corpus],
        }
    )
    roles_label = ", ".join(selected_roles) or "(none - fail-closed)"
    st.subheader(f"Embedding space for roles: {roles_label}")
    st.scatter_chart(plot_df, x="x", y="y", color="scope", size=90)

    comparison = recall_comparison(preset, selected_roles, k=k, corpus=corpus)
    gain = comparison["pre_count"] - comparison["post_count"]
    if comparison["pre_count"] == 0:
        st.warning(
            "No authorized material matches this scope/query - both strategies correctly "
            "return nothing (fail-closed)."
        )
    elif gain > 0:
        pct_post = int(round(100.0 * comparison["post_count"] / comparison["pre_count"]))
        st.success(
            f"**+{gain} authorized chunk(s) recovered** by in-DB pre-filtering: effective "
            f"recall {pct_post}% under the anti-pattern vs 100% on the production path "
            f"(same query, same corpus, k={comparison['k']})."
        )
    if not comparison["wasted_slots"] and len(selected_roles) == len(ROLES):
        st.info(
            "Degenerate case: every role is selected, so no chunk is out of scope and both "
            "strategies necessarily agree. Deselect roles to create unauthorized rows - that "
            "is the only condition under which pre-filtering buys anything."
        )
    col_pre, col_post = st.columns(2)
    with col_pre:
        st.metric(
            "Pre-filter (production path) results",
            comparison["pre_count"],
            **({"delta": f"+{gain} vs anti-pattern"} if gain > 0 else {}),
        )
        st.dataframe(
            pd.DataFrame(comparison["pre_results"])[["chunk_id", "title", "similarity"]]
            if comparison["pre_results"]
            else pd.DataFrame(columns=["chunk_id", "title", "similarity"]),
            width="stretch",
            hide_index=True,
        )
    with col_post:
        post_delta = {}
        if comparison["wasted_slots"] > 0:
            # Negative delta -> Streamlit's default red: wasted slots are bad news.
            post_delta = {"delta": f"-{comparison['wasted_slots']} slots wasted"}
        st.metric(
            "Post-filter (anti-pattern) results",
            comparison["post_count"],
            **post_delta,
        )
        st.dataframe(
            pd.DataFrame(comparison["post_results"])[["chunk_id", "title", "similarity"]]
            if comparison["post_results"]
            else pd.DataFrame(columns=["chunk_id", "title", "similarity"]),
            width="stretch",
            hide_index=True,
        )

    if comparison["missed_by_postfilter"]:
        missed = ", ".join(comparison["missed_by_postfilter"])
        st.error(
            f"Recall starvation: post-filtering lost "
            f"{len(comparison['missed_by_postfilter'])} AUTHORIZED chunks the pre-filter "
            f"found: {missed}"
        )
        st.caption(
            "Reading the left table: similarities can be **negative** here - cosine over raw "
            "embeddings has no floor, and a finance query simply has no friends on an "
            "engineer-only shelf. That is the point: pre-filtering still surfaces the best "
            "*authorized* material (even when mediocre), while the anti-pattern surfaces "
            "nothing at all. Rows carrying a second role (e.g. EXE-004 under engineer) model "
            "shared governance documents allowed to adjacent roles."
        )
    elif selected_roles and len(selected_roles) < len(ROLES):
        st.success("No starvation for this preset/role combination - try restricting roles.")

    with st.expander("How to reproduce the production behavior"):
        st.markdown(
            "- SQL centerpiece: README §3 (`allowed_roles ?| $2` CTE + RRF fusion).\n"
            "- Invariant pins: `tests/test_architectural_invariants.py`, "
            "`tests/test_role_sanitization_contract.py`.\n"
            "- Threat-model annex: `SECURITY.md` (vector access-pattern privacy)."
        )


if __name__ == "__main__":  # pragma: no cover
    _render()
