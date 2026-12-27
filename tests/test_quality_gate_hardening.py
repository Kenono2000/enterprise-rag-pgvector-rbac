"""
tests/test_quality_gate_hardening.py
-------------------------------------
Regression tests for the quality-gate hardening layer added to agent/workflow.py:

1. Destructive-shrink guard — whole-file content patches may not silently delete
   existing top-level symbols (the tests/test_agent.py -725-line catastrophe).
2. Pre-commit integrity gate — split-brain states (test patches landed while
   production patches were rejected) block the automated commit.
3. Red-test escalation — failing pytest gates force pending_human_approval and a
   DRAFT pull request instead of auto-approved live PRs.
4. Idempotency pre-flight + identity-patch reinterpretation — already-implemented
   requests resolve as no_change_needed instead of burning repair cycles.
"""

import shutil
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agent.workflow import (
    JudgeVerdict,
    LangGraphSDLCWorkflow,
    PatchProposal,
    destructive_shrink_violation,
    issue_markers,
    tree_contains_all_markers,
)


def git(root, *args):
    return subprocess.run(  # noqa: S603
        ["git", *args], cwd=root, check=True, capture_output=True, text=True  # noqa: S607
    )


def _commit_all(root):
    git(root, "add", ".")
    git(
        root,
        "-c", "user.email=test@example.com",
        "-c", "user.name=Test",
        "commit", "-m", "initial",
    )


@pytest.fixture(scope="module")
def _seeded_repo_template(tmp_path_factory):
    """Build the committed sandbox template once per module for fast isolated copies."""
    root = tmp_path_factory.mktemp("seeded_repo_template")
    git(root, "init")
    (root / "value.py").write_text(
        "VALUE = 1\ndef compute_value():\n    return VALUE\n", encoding="utf-8"
    )
    (root / "sample.py").write_text("VALUE = 1\n", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests" / "test_legacy.py").write_text(
        "def test_legacy_alpha():\n    assert True\n\n\n"
        "def test_legacy_beta():\n    assert True\n\n\n"
        "def test_legacy_gamma():\n    assert True\n",
        encoding="utf-8",
    )
    _commit_all(root)
    return root


@pytest.fixture()
def seeded_repo(tmp_path, _seeded_repo_template):
    """An isolated copy of the committed sandbox repo exercising all hardened paths."""
    dest = tmp_path / "repo"
    shutil.copytree(_seeded_repo_template, dest)
    return dest


def make_workflow(sandbox_root, test_command='python -c "assert True"', **kwargs):
    """Build an offline workflow with a stubbed judge (no network, deterministic PASS)."""
    wf = LangGraphSDLCWorkflow(
        sandbox_root=str(sandbox_root),
        test_command=test_command,
        push=False,
        max_repairs=1,
        **kwargs,
    )
    wf.judge.evaluate_diff = AsyncMock(
        return_value=JudgeVerdict(verdict="PASS", passed=True, score=1.0)
    )
    return wf


def make_payload(number, title, body, patches=None):
    payload = {
        "issue": {"number": number, "title": title, "body": body},
        "repository": {"full_name": "org/repo"},
    }
    if patches is not None:
        payload["patches"] = patches
    return payload


# ---------------------------------------------------------------------------
# 1. Destructive-shrink guard (pure function)
# ---------------------------------------------------------------------------

def test_destructive_shrink_flags_test_symbol_loss():
    old_text = (
        "def test_one():\n    assert True\n\n\n"
        "def test_two():\n    assert True\n\n\n"
        "def helper_x():\n    return 1\n"
    )
    new_text = "def test_one():\n    assert True\n"
    msg = destructive_shrink_violation("tests/test_x.py", old_text, new_text)
    assert msg is not None
    assert "Destructive shrink" in msg
    assert "test_two" in msg
    assert "patch not applied" in msg


def test_destructive_shrink_allows_minor_refactors():
    many = "".join(f"def helper_{i}():\n    return {i}\n\n\n" for i in range(40))
    # Dropping one non-test helper from a large file: negligible shrinkage → allowed.
    trimmed = many.replace("def helper_39():\n    return 39\n\n\n", "")
    assert destructive_shrink_violation("mod.py", many, trimmed) is None
    # Comment-only changes never remove symbols → allowed.
    assert destructive_shrink_violation("mod.py", many, many + "# note\n") is None
    # Unparseable input is deferred to the caller's syntax validation.
    assert destructive_shrink_violation("mod.py", "def broken(:\n", "x = 1\n") is None


def test_apply_logic_rejects_destructive_content_overwrite(tmp_path):
    legacy = tmp_path / "tests" / "test_legacy.py"
    legacy.parent.mkdir()
    legacy.write_text(
        "def test_legacy_alpha():\n    assert True\n\n\n"
        "def test_legacy_beta():\n    assert True\n",
        encoding="utf-8",
    )
    original = legacy.read_text(encoding="utf-8")
    wf = make_workflow(tmp_path)
    applied, present = [], []
    violations = wf._apply_patches_logic(
        [
            PatchProposal(
                file_path="tests/test_legacy.py",
                content="def test_only():\n    assert True\n",
            )
        ],
        {},
        applied,
        present,
    )
    assert any("Destructive shrink" in v for v in violations)
    assert applied == []
    assert legacy.read_text(encoding="utf-8") == original  # file untouched


# ---------------------------------------------------------------------------
# 2. Identity patches over verbatim-present content → already-implemented signal
# ---------------------------------------------------------------------------

def test_identity_patch_recorded_as_already_present(tmp_path):
    target = tmp_path / "sample.py"
    target.write_text('BLOCK = "keep"\n', encoding="utf-8")
    wf = make_workflow(tmp_path)
    applied, present = [], []
    violations = wf._apply_patches_logic(
        [
            PatchProposal(
                file_path="sample.py",
                search='BLOCK = "keep"\n',
                replace='BLOCK = "keep"\n',
            )
        ],
        {},
        applied,
        present,
    )
    assert violations == []
    assert present == ["sample.py"]
    assert applied == []
    assert target.read_text(encoding="utf-8") == 'BLOCK = "keep"\n'

    # An identity patch whose block is NOT in the file keeps the classic violation.
    violations2 = wf._apply_patches_logic(
        [
            PatchProposal(
                file_path="sample.py",
                search="MISSING_BLOCK_XYZ\n",
                replace="MISSING_BLOCK_XYZ\n",
            )
        ],
        {},
        [],
        [],
    )
    assert len(violations2) == 1
    assert "No-op patch" in violations2[0]


# ---------------------------------------------------------------------------
# 3. Pre-commit integrity gate (split-brain / corruption catcher)
# ---------------------------------------------------------------------------

def test_pre_commit_integrity_check_catches_split_brain(tmp_path):
    wf = make_workflow(tmp_path)

    # Clean state passes.
    (tmp_path / "mod.py").write_text("X = 1\n", encoding="utf-8")
    assert wf._pre_commit_integrity_check(["mod.py"]) == []

    # Missing file is flagged.
    problems = wf._pre_commit_integrity_check(["ghost.py"])
    assert any("missing on disk" in p for p in problems)

    # Syntax corruption is flagged.
    (tmp_path / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    problems = wf._pre_commit_integrity_check(["broken.py"])
    assert any("Post-apply parse failure" in p for p in problems)

    # Split-brain replica: an applied test file calling a symbol that was never
    # inserted into production code must turn RED and block the commit.
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "test_splitbrain.py").write_text(
        "class Thing:\n    pass\n\n\n"
        "def test_missing_hook():\n    assert Thing.missing_hook() is None\n",
        encoding="utf-8",
    )
    problems = wf._pre_commit_integrity_check(["tests/test_splitbrain.py"])
    assert any("RED" in p for p in problems)


# ---------------------------------------------------------------------------
# 4. Idempotency pre-flight markers + tree containment + routing
# ---------------------------------------------------------------------------

def test_issue_markers_extraction_and_filters():
    title = "Emit X-Content-Type-Options and Referrer-Policy security headers on all API responses"
    body = (
        "Set the headers in trace_http_requests middleware in app/main.py including early "
        "/mcp JSONResponse returns; add test_health_emits_security_headers_case_insensitive "
        "verifying DatabaseManager.secure_search path and _prepare_issue_context wiring. P2."
    )
    markers = issue_markers(title, body)
    for expected in (
        "X-Content-Type-Options",
        "Referrer-Policy",
        "trace_http_requests",
        "test_health_emits_security_headers_case_insensitive",
        "DatabaseManager.secure_search",
        "_prepare_issue_context",
    ):
        assert expected in markers, f"missing marker {expected}"
    assert len(markers) <= 24
    assert all(len(m) >= 6 for m in markers)
    # Prose and file-extension tokens must never become markers.
    assert not any(m.endswith(".py") for m in markers)
    assert "JSONResponse" not in markers  # plain word, no structural shape


def test_tree_contains_all_markers_semantics(tmp_path, tmp_path_factory):
    git(tmp_path, "init")
    (tmp_path / "impl.py").write_text(
        "alpha_beta_gamma = 1\ndelete_me_later = 2\n", encoding="utf-8"
    )
    _commit_all(tmp_path)
    assert tree_contains_all_markers(["alpha_beta_gamma"], tmp_path) is True
    assert tree_contains_all_markers(["alpha_beta_gamma", "delta_epsilon_zeta"], tmp_path) is False
    assert tree_contains_all_markers([], tmp_path) is False
    # Outside a git repository → fail open (never skip work on uncertainty).
    elsewhere = tmp_path_factory.mktemp("not_a_repo")
    assert tree_contains_all_markers(["alpha_beta_gamma"], elsewhere) is False


def test_route_after_initialize_mapping():
    assert LangGraphSDLCWorkflow.route_after_initialize({}) == "propose"
    assert LangGraphSDLCWorkflow.route_after_initialize({"preflight_skip": False}) == "propose"
    assert (
        LangGraphSDLCWorkflow.route_after_initialize({"preflight_skip": True})
        == "already_implemented"
    )


@pytest.mark.asyncio
async def test_preflight_skips_when_all_markers_already_present(seeded_repo):
    (seeded_repo / "headers_impl.py").write_text(
        'SECURITY_HEADERS = {\n'
        '    "X-Content-Type-Options": "nosniff",\n'
        '    "Referrer-Policy": "no-referrer",\n'
        "}\n\n\n"
        "def emit_security_headers(response):\n"
        '    response.headers["security_headers_emitted"] = "true"\n',
        encoding="utf-8",
    )
    _commit_all(seeded_repo)
    wf = make_workflow(seeded_repo)
    out = await wf.initialize({
        "payload": make_payload(
            900,
            "Emit X-Content-Type-Options and Referrer-Policy on all responses",
            "Wire emit_security_headers into middleware and confirm security_headers_emitted "
            "lands on every response.",
        )
    })
    assert out["preflight_skip"] is True
    assert LangGraphSDLCWorkflow.route_after_initialize(out) == "already_implemented"
    assert len(out["crew_trace"]) == 1
    assert out["crew_trace"][0].get("task_name") == "idempotency_preflight"


@pytest.mark.asyncio
async def test_preflight_fails_open(seeded_repo, monkeypatch):
    # Kill switch disables the pre-flight entirely.
    monkeypatch.setenv("SDLC_IDEMPOTENCY_PREFLIGHT", "false")
    wf = make_workflow(seeded_repo)
    out = await wf.initialize({
        "payload": make_payload(
            904,
            "Emit X-Content-Type-Options and Referrer-Policy on all responses",
            "Wire emit_security_headers into middleware.",
        )
    })
    assert out["preflight_skip"] is False
    monkeypatch.delenv("SDLC_IDEMPOTENCY_PREFLIGHT", raising=False)

    # Prose-only issue yields too few distinctive markers → no skipping.
    out2 = await wf.initialize({
        "payload": make_payload(905, "Improve things overall", "Make general improvements.")
    })
    assert out2["preflight_skip"] is False

    # Markers referenced by the issue are absent from the tree → do not skip.
    (seeded_repo / "absent_feature.py").write_text("x = 1\n", encoding="utf-8")
    _commit_all(seeded_repo)
    out3 = await wf.initialize({
        "payload": make_payload(
            906,
            "Add totally_new_thing_flag support",
            "Introduce totally_new_thing_flag and wire it into thing_registry_lookup hooks.",
        )
    })
    assert out3["preflight_skip"] is False


# ---------------------------------------------------------------------------
# 5. End-to-end run() dispositions
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_run_identity_patch_resolves_no_change_needed(seeded_repo):
    wf = make_workflow(seeded_repo)
    result = await wf.run(make_payload(
        901,
        "Keep value semantics stable",
        "Ensure VALUE stays at 1 across responses.",
        patches=[{"file_path": "value.py", "search": "VALUE = 1\n", "replace": "VALUE = 1\n"}],
    ))
    assert result["status"] == "no_change_needed"
    assert result["pushed"] is False
    assert result["pull_request_url"] is None
    assert result["git_error"] is None
    assert "identity replacement" in result["approval_card"]["reason"]
    # Nothing was committed and nothing changed on disk.
    assert len(git(seeded_repo, "log", "--oneline").stdout.strip().splitlines()) == 1
    assert (seeded_repo / "value.py").read_text(encoding="utf-8") == (
        "VALUE = 1\ndef compute_value():\n    return VALUE\n"
    )


@pytest.mark.asyncio
async def test_run_destructive_patch_never_committed(seeded_repo):
    wf = make_workflow(seeded_repo)
    original = (seeded_repo / "tests" / "test_legacy.py").read_text(encoding="utf-8")
    result = await wf.run(make_payload(
        902,
        "Tighten legacy suite",
        "Make the legacy assertions stricter over time.",
        patches=[{
            "file_path": "tests/test_legacy.py",
            "content": "def test_only():\n    assert True\n",
        }],
    ))
    assert result["status"] == "no_changes"
    assert "Destructive shrink" in result["approval_card"]["reason"]
    assert len(git(seeded_repo, "log", "--oneline").stdout.strip().splitlines()) == 1
    assert (seeded_repo / "tests" / "test_legacy.py").read_text(encoding="utf-8") == original


@pytest.mark.asyncio
async def test_run_red_tests_yield_pending_draft_pr(seeded_repo):
    wf = make_workflow(seeded_repo, test_command='python -c "raise SystemExit(3)"')
    recorded = {}

    def fake_create_pr(event, branch, violations=None, test_summary="",
                       affected_files=None, draft=False):
        recorded.update(draft=draft, branch=branch, violations=list(violations or []))
        return "https://example.invalid/pr/1"

    wf._create_pr = fake_create_pr
    wf._push = lambda branch: True  # type: ignore[method-assign]

    result = await wf.run(make_payload(
        903,
        "Bump default value",
        "Raise VALUE to two for the new baseline.",
        patches=[
            # (a) clean production change → applies and commits
            {"file_path": "sample.py", "content": "VALUE = 2\n"},
            # (b) destructive overwrite → rejected, forces continue_with_violations so
            #     the red-test posture is exercised at finalize without a repair loop
            {
                "file_path": "tests/test_legacy.py",
                "content": "def test_only():\n    assert True\n",
            },
        ],
    ))

    # Red gate ⇒ escalated approval card, draft PR, human review — never auto-approved.
    assert result["status"] == "pending_approval"
    assert result["approval_card"]["status"] == "pending_human_approval"
    assert "DRAFT" in result["approval_card"]["reason"]
    assert recorded.get("draft") is True
    assert result["pull_request_url"] == "https://example.invalid/pr/1"
    # The clean patch was committed; the destructive one left its target untouched.
    assert len(git(seeded_repo, "log", "--oneline").stdout.strip().splitlines()) == 2
    assert (seeded_repo / "sample.py").read_text(encoding="utf-8") == "VALUE = 2\n"
    assert "test_legacy_alpha" in (seeded_repo / "tests" / "test_legacy.py").read_text(
        encoding="utf-8"
    )


# ---------------------------------------------------------------------------
# 6. Security hard block: non-retryable violations roll back instead of shipping
# ---------------------------------------------------------------------------

def test_check_audit_results_hard_blocks_security_violations(tmp_path):
    wf = make_workflow(tmp_path)
    base_state = {
        "stagnation_tripped": False,
        "judge_verdict": {},
        "attempt": 0,
        "max_attempts": 1,
        "payload": {},
    }
    # Secret leak: hard rollback even though repair budget remains available.
    state = dict(base_state, violations=["[app/db.py] Potential secret detected: OPENAI_KEY"])
    assert wf.check_audit_results(state) == "rollback"
    # Protected-path tampering: likewise hard-blocked, including past max attempts.
    state2 = dict(
        base_state,
        attempt=5,
        violations=["[.env] Protected path modification blocked: '.env'"],
    )
    assert wf.check_audit_results(state2) == "rollback"
    # Ordinary violations still follow the repair/continue matrix (unchanged).
    state3 = dict(
        base_state,
        violations=["[x.py] Search block not found in file; patch not applied."],
    )
    assert wf.check_audit_results(state3) == "repair"
    state4 = dict(state3, attempt=1)
    assert wf.check_audit_results(state4) == "continue_with_violations"
    # Clean state passes.
    assert wf.check_audit_results(dict(base_state, violations=[])) == "passed"
    # Stagnation still rolls back.
    assert wf.check_audit_results(dict(base_state, stagnation_tripped=True)) == "rollback"


@pytest.mark.asyncio
async def test_run_secret_tainted_patch_rolls_back(seeded_repo):
    wf = make_workflow(seeded_repo)
    tainted = 'API_KEY = "sk-' + "abcdef1234567890abcdef1234567890" + '"\n'
    result = await wf.run(make_payload(
        910,
        "Store provider credential",
        "Persist the API credential constant for downstream callers.",
        patches=[{"file_path": "sample.py", "content": tainted}],
    ))
    # Hard block ⇒ nothing committed, working tree restored, PR never created.
    assert result["status"] == "rolled_back"
    assert result["pushed"] is False
    assert result["pull_request_url"] is None
    assert result["approval_card"]["status"] == "rejected"
    assert len(git(seeded_repo, "log", "--oneline").stdout.strip().splitlines()) == 1
    assert (seeded_repo / "sample.py").read_text(encoding="utf-8") == "VALUE = 1\n"


# ---------------------------------------------------------------------------
# 7. Baseline-only triage labeling (honest-signal guard)
# ---------------------------------------------------------------------------

def test_relevant_tests_executed_helper(tmp_path):
    wf = make_workflow(tmp_path)
    event = SimpleNamespace(
        title="Emit headers",
        description="Cover it in tests/test_metrics.py per the contract.",
    )
    wf.test_command = "python -m pytest -q tests/test_metrics.py tests/test_rag.py"
    assert wf._relevant_tests_executed(event, []) is True  # issue path executed
    wf.test_command = "python -m pytest -q tests/test_utilities.py tests/test_rag.py"
    assert wf._relevant_tests_executed(event, []) is False  # unrelated baseline only
    assert wf._relevant_tests_executed(event, ["tests/test_anything.py"]) is True
    assert wf._relevant_tests_executed(None, []) is False


@pytest.mark.asyncio
async def test_run_green_baseline_labeled_baseline_only(seeded_repo):
    wf = make_workflow(seeded_repo)
    result = await wf.run(make_payload(
        911,
        "Adjust default value",
        "Keep VALUE semantics consistent across responses.",
        patches=[{"file_path": "sample.py", "content": "VALUE = 2\n"}],
    ))
    assert result["status"] == "completed"
    summary = result["triage_summary"]["concise_summary"]
    assert summary.startswith("baseline-only:"), summary
    # Original wording is preserved behind the label, and the crew trace shows it too.
    assert "All requested test targets passed" in summary
    triager_entries = [
        step for step in result["crew_trace"] if step.get("task_name") == "run_tests"
    ]
    assert triager_entries
    assert all("baseline-only" in str(step.get("summary", "")) for step in triager_entries)


@pytest.mark.asyncio
async def test_run_unlabeled_when_applied_test_file_executed(seeded_repo, monkeypatch):
    wf = make_workflow(seeded_repo)
    integrity_calls = []

    def _stub_integrity(applied_files):
        integrity_calls.append(sorted(applied_files))
        return []

    # Real pytest rerun is smoke-tested in test_pre_commit_integrity_check_catches_split_brain;
    # stub it here to isolate the baseline-only triage labeling assertion.
    monkeypatch.setattr(wf, "_pre_commit_integrity_check", _stub_integrity)
    result = await wf.run(make_payload(
        912,
        "Introduce compute_value helper",
        "Introduce compute_value helper in sample.py and cover it in "
        "tests/test_helper_added.py.",
        patches=[
            {"file_path": "sample.py", "content": "VALUE = 2\n"},
            {
                "file_path": "tests/test_helper_added.py",
                "content": "def test_helper_added_ok():\n    assert True\n",
            },
        ],
    ))
    assert integrity_calls == [["sample.py", "tests/test_helper_added.py"]]
    summary = result["triage_summary"]["concise_summary"]
    assert not summary.startswith("baseline-only:")
    assert result["triage_summary"]["failure_category"] == "none"
