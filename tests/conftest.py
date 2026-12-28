"""Hermetic offline test configuration for enterprise-rag-pgvector-rbac."""

import os

# Override .env production/live-service settings before app modules run
# load_dotenv(..., override=False), keeping unit tests offline and hermetic.
os.environ["ENVIRONMENT"] = "development"
os.environ["DATABASE_URL"] = ""
os.environ["OTEL_ENABLED"] = "false"
os.environ["RETRIEVAL_BACKEND"] = "pgvector"
os.environ.setdefault("REQUIRE_GOOGLE_AUTH", "true")
os.environ.setdefault("SKIP_STARTUP_SCAN", "true")


# ---------------------------------------------------------------------------
# Windows tmp_path stability (Batch 2 / #10)
# ---------------------------------------------------------------------------
#
# On Windows, pytest's tmp_path_factory teardown (cleanup_dead_symlinks ->
# cleanup_numbered_dir) can raise PermissionError [WinError 5] Access is
# denied when resolving paths under C:\Windows\Temp\pytest-of-<user>\pytest-
# current. This is transient: file locks / AV scanning / symlink state vary
# between runs, so the same suite passes on rerun. It does not affect any
# test result — it happens in session teardown after all tests complete.
#
# Monkeypatch cleanup_dead_symlinks so a transient Windows temp-dir access
# error cannot turn a green suite red at teardown. All test results are
# already recorded by this point.


def _safe_cleanup_dead_symlinks(root):  # noqa: D401
    """Wrap pytest's cleanup_dead_symlinks to swallow transient Windows errors."""
    import _pytest.pathlib as _pp

    try:
        _pp._orig_cleanup_dead_symlinks(root)
    except (PermissionError, OSError):  # noqa: BLE001
        # Windows temp-dir access error; harmless, vanishes on rerun.
        pass


# Patch once at import time so pytest's teardown uses the safe wrapper.
try:
    import _pytest.pathlib as _pytest_pathlib

    if not hasattr(_pytest_pathlib, "_orig_cleanup_dead_symlinks"):
        _pytest_pathlib._orig_cleanup_dead_symlinks = (
            _pytest_pathlib.cleanup_dead_symlinks
        )
        _pytest_pathlib.cleanup_dead_symlinks = _safe_cleanup_dead_symlinks
except ImportError:  # pytest not installed (shouldn't happen in test env)
    pass
