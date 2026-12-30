"""
streamlit_app.py
----------------
Zero-Trust Enterprise RAG demo with Google OAuth 2.0 PKCE authentication.

PKCE Flow (browser → Google → back to this page)
-------------------------------------------------
1. User clicks "Sign in with Google".
2. App builds an authorization URL with a code_verifier + code_challenge,
   stores them in st.session_state, then redirects the browser via st.link_button.
3. Google redirects to this Streamlit app's URL with ?code=<auth_code>&state=<csrf>.
4. On the next script rerun (Streamlit re-runs on URL params), the app detects
   the ?code= param, exchanges it for tokens, verifies the ID token, and stores
   the user identity in session_state.
5. The PKCE state is cleared so the token is never exchanged twice.

Environment / Secrets required
--------------------------------
    GOOGLE_CLIENT_ID        — OAuth 2.0 Web Application client ID
    GOOGLE_REDIRECT_URI     — Must match a registered redirect URI in Google Cloud Console
                              e.g. https://enterprise-rag-pgvector-rbac.streamlit.app/
                              or   http://localhost:8501/ for local dev
    DATABASE_URL            — PostgreSQL connection string (can also be in st.secrets)
    OPENAI_API_KEY          — Optional; mock responses used if absent

Streamlit secrets (secrets.toml or Streamlit Cloud UI):
    [default]
    GOOGLE_CLIENT_ID = "..."
    GOOGLE_REDIRECT_URI = "..."
    DATABASE_URL = "..."
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
import threading
import time as _time
from typing import List, Optional

from dotenv import find_dotenv, load_dotenv

load_dotenv(find_dotenv(), override=False)

import importlib

import streamlit as st

# Sync Streamlit secrets into os.environ BEFORE importing app.observability (which
# initializes its global OTel tracer at module import time).
try:
    for _k, _v in st.secrets.items():
        if isinstance(_v, bool):
            os.environ.setdefault(str(_k), "true" if _v else "false")
        elif isinstance(_v, (str, int, float)):
            os.environ.setdefault(str(_k), str(_v))
except Exception:  # noqa: S110
    pass

import app.db.llm as _llm_module
from app.auth import (
    KNOWN_ROLES,
    build_authorization_url,
    decode_pkce_state,
    decode_session_cookie,
    encode_session_cookie,
    ensure_google_application_credentials,
    exchange_code_for_tokens_sync,
    extract_roles,
    verify_google_token,
)

importlib.reload(_llm_module)
import time

from app.db import DatabaseManager
from app.db.llm import (
    chat_completion,
    chat_completion_stream_sync,
    generate_embedding,
    get_active_chat_model,
    is_chat_backend_ready,
)
from app.memory.store import SharedMemoryStore
from app.observability import tracer

_log_level = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=getattr(logging, _log_level, logging.INFO))
logger = logging.getLogger(__name__)
logger.info("Streamlit logging level set to %s", _log_level)

# Ensure Google credentials exist (dynamically from st.secrets with local fallback)
ensure_google_application_credentials()

# ---------------------------------------------------------------------------
# SessionIdleManager & Cookie Configuration (SOC-2 / HIPAA Compliance)
# ---------------------------------------------------------------------------
IDLE_TIMEOUT_SECONDS = 15 * 60       # 15 minutes inactivity limit
MAX_SESSION_SECONDS = 12 * 3600      # 12 hours absolute session ceiling
SESSION_COOKIE_NAME = "enterprise_rag_session"


# ---------------------------------------------------------------------------
# Server-side PKCE state store
# ---------------------------------------------------------------------------
# WHY THIS EXISTS:
# When st.link_button navigates the browser to Google, and Google redirects back
# with ?code=..., Streamlit treats the returning request as a brand-new session.
# st.session_state is completely wiped, so any code_verifier / oauth_state stored
# there is gone — causing the "OAuth state mismatch" error.
#
# FIX: store {state_token -> code_verifier} in a module-level dict on the server.
# The module persists for the lifetime of the Streamlit process, surviving the
# browser round-trip. The state token is cryptographically random (128-bit), so
# it cannot be guessed — this preserves CSRF protection without session_state.
#
# Each entry is cleaned up immediately after a successful or failed exchange.
# ---------------------------------------------------------------------------
_pkce_store_lock = threading.Lock()
# {state_token: {"verifier": str, "created_at": float}}
_pkce_store: dict[str, dict] = {}
# discard dangling entries after 24 hours (prevents idle sign-in page expiration)
_PKCE_TTL_SECONDS = 24 * 3600


def _pkce_store_put(state: str, verifier: str) -> None:
    with _pkce_store_lock:
        _pkce_store[state] = {"verifier": verifier, "created_at": _time.monotonic()}
        # Evict expired entries (keeps memory bounded)
        expired = [
            k for k, v in _pkce_store.items()
            if _time.monotonic() - v["created_at"] > _PKCE_TTL_SECONDS
        ]
        for k in expired:
            del _pkce_store[k]


def _pkce_store_pop(state: str) -> str | None:
    with _pkce_store_lock:
        entry = _pkce_store.pop(state, None)
        if entry is None:
            return None
        if _time.monotonic() - entry["created_at"] > _PKCE_TTL_SECONDS:
            return None  # expired
        return entry["verifier"]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _secret(key: str) -> Optional[str]:
    """Read a config value from env vars or Streamlit secrets (in that order)."""
    value = os.getenv(key) or os.getenv(key.upper())
    if not value:
        try:
            value = st.secrets.get(key) or st.secrets.get(key.upper())  # type: ignore[attr-defined]
        except Exception as exc:
            logger.debug("Secret lookup failed for %s: %s", key, exc)
    return value


def _is_google_auth_required() -> bool:
    """Check if Google OAuth is strictly required (defaults to False if explicitly configured as
    false)."""
    val = _secret("REQUIRE_GOOGLE_AUTH")
    if val is None:
        return False
    return str(val).strip().lower() in ("true", "1", "yes")



_BG_LOOP: Optional[asyncio.AbstractEventLoop] = None


def _get_bg_loop() -> asyncio.AbstractEventLoop:
    global _BG_LOOP
    if _BG_LOOP is None or _BG_LOOP.is_closed():
        import sys
        import threading

        _BG_LOOP = (
            asyncio.SelectorEventLoop()
            if sys.platform == "win32"
            else asyncio.new_event_loop()
        )
        t = threading.Thread(target=_BG_LOOP.run_forever, daemon=True)
        t.start()
    return _BG_LOOP


def run_async(coro):
    """
    Thread-safe async runner using a single persistent background event loop
    so asyncpg connection pools remain bound to a live loop across reruns.
    """
    return asyncio.run_coroutine_threadsafe(coro, _get_bg_loop()).result()


@st.cache_resource
def get_shared_db_pool():
    """
    Cached connection pool shared safely across Streamlit sessions.
    Prevents connection pool exhaustion under concurrent multi-user load.
    """
    return run_async(DatabaseManager.get_pool())


def _get_redirect_uri() -> str:
    uri = _secret("GOOGLE_REDIRECT_URI")
    if not uri:
        # Fallback: derive from Streamlit's own URL if running on Cloud
        # In local dev this becomes http://localhost:8501/
        uri = "http://localhost:8501/"
    # Defensive normalization: strip accidental duplicated protocol schemes (e.g. https://https://)
    while uri.startswith("https://https://"):
        uri = uri[8:]
    while uri.startswith("http://http://"):
        uri = uri[7:]
    return uri


# ---------------------------------------------------------------------------
# PKCE session management
# ---------------------------------------------------------------------------


def _handle_oauth_callback() -> None:
    """
    Detect ?code= in the query params and exchange it for tokens.
    Must be called before any other rendering so session state is populated.

    The code_verifier is retrieved from the server-side _pkce_store (not
    session_state) because Streamlit resets session_state when the browser
    navigates away to Google and back.
    """
    params = st.query_params
    code = params.get("code")
    returned_state = params.get("state")

    if not code:
        return  # Not a callback — nothing to do

    # Retrieve and validate the code_verifier.
    # 1. First attempt: decode from stateless HMAC-signed state (immune to restarts/reloads).
    # 2. Second attempt: fallback to server-side memory store.
    code_verifier = None
    if returned_state:
        code_verifier = decode_pkce_state(returned_state)
        if not code_verifier:
            code_verifier = _pkce_store_pop(returned_state)

    if not code_verifier:
        st.error(
            "⚠️ Sign-in session expired or state mismatch. "
            "This can happen if the sign-in took more than 5 minutes "
            "or the page was refreshed mid-flow. Please sign in again."
        )
        _clear_auth()
        st.query_params.clear()
        return

    with st.spinner("Exchanging authorization code for tokens…"):
        try:
            tokens = exchange_code_for_tokens_sync(
                code=code,
                code_verifier=code_verifier,
                redirect_uri=_get_redirect_uri(),
            )
        except Exception as exc:
            st.error(f"Token exchange failed: {exc}")
            _clear_auth()
            st.query_params.clear()
            return

    id_token = tokens.get("id_token")
    if not id_token:
        st.error("Google did not return an ID token.")
        _clear_auth()
        st.query_params.clear()
        return

    # Verify the ID token via Google JWKS
    try:
        payload = verify_google_token(id_token)
    except Exception as exc:
        st.error(f"Token verification failed: {exc}")
        _clear_auth()
        st.query_params.clear()
        return

    roles = extract_roles(payload)
    logger.info("Extracted roles 1: %s", roles)

    # Persist identity and session credentials in session_state
    now = _time.time()
    st.session_state["authenticated"] = True
    st.session_state["id_token"] = id_token
    st.session_state["access_token"] = tokens.get("access_token", "")
    st.session_state["refresh_token"] = tokens.get("refresh_token", "")
    st.session_state["token_exp"] = payload.get("exp", 0)
    st.session_state["token_iat"] = payload.get("iat", 0)
    st.session_state["auth_time"] = payload.get("auth_time", payload.get("iat", now))
    st.session_state["login_time"] = now
    st.session_state["last_activity"] = now
    st.session_state["user_sub"] = payload.get("sub")
    st.session_state["user_email"] = payload.get("email", "")
    st.session_state["user_name"] = payload.get("name", payload.get("email", ""))
    st.session_state["user_picture"] = payload.get("picture", "")
    st.session_state["app_roles"] = roles

    # Stage HMAC-signed cookie to persist session across browser refreshes (F5)
    session_payload = {
        "sub": payload.get("sub"),
        "email": payload.get("email", ""),
        "name": payload.get("name", payload.get("email", "")),
        "picture": payload.get("picture", ""),
        "roles": roles,
        "id_token": id_token,
        "access_token": tokens.get("access_token", ""),
        "refresh_token": tokens.get("refresh_token", ""),
        "token_exp": payload.get("exp", 0),
        "token_iat": payload.get("iat", 0),
        "auth_time": payload.get("auth_time", payload.get("iat", now)),
        "login_time": now,
        "last_activity": now,
    }
    st.session_state["_cookie_to_set"] = encode_session_cookie(
        session_payload,
        ttl_seconds=MAX_SESSION_SECONDS
    )
    st.session_state.pop("_just_signed_out", None)

    # Remove ?code= from URL (cleaner UX, prevents double-exchange on refresh)
    st.query_params.clear()

    st.rerun()


def _clear_auth() -> None:
    for key in [
        "authenticated", "id_token", "access_token", "refresh_token",
        "token_exp", "token_iat", "auth_time", "login_time", "last_activity",
        "user_sub", "user_email", "user_name", "user_picture", "app_roles",
        "_cookie_to_set", "messages",
    ]:
        st.session_state.pop(key, None)
    st.session_state["_cookie_to_clear"] = True
    st.session_state["_just_signed_out"] = True


def _is_authenticated() -> bool:
    return bool(st.session_state.get("authenticated"))


def _clear_chat_history_from_db(caller_key: str) -> None:
    """Persist an empty chat history checkpoint so the conversation is cleared
    even after a session restart or database restart."""
    thread_id = f"chat_history:{caller_key}"
    try:
        run_async(
            asyncio.wait_for(
                DatabaseManager.save_workflow_checkpoint(
                    thread_id=thread_id,
                    checkpoint_id="latest",
                    checkpoint_payload={"messages": []},
                    metadata={"caller_id": caller_key, "action": "auto_cleared_idle_timeout"},
                    checkpoint_ns="advisory_chat",
                ),
                timeout=10.0,
            )
        )
    except Exception as exc:
        logger.warning("Could not auto-clear chat history in DB: %s", exc)


def _check_session_lifecycle() -> bool:
    """
    Evaluate SessionIdleManager invariants:
    1. Inactivity timeout (15 mins)
    2. Absolute session ceiling (12 hours)
    Returns True if session is valid, False if terminated.
    """
    if not _is_authenticated():
        return True

    now = _time.time()
    last_act = st.session_state.get("last_activity", now)
    login_t = st.session_state.get("login_time", now)
    caller_key = st.session_state.get(
        "user_email"
    ) or st.session_state.get("user_sub") or "anonymous"

    # 1. Inactivity Timeout Check (SOC-2 / HIPAA mandate)
    if now - last_act > IDLE_TIMEOUT_SECONDS:
        logger.warning("Session terminated: user idle for > 15 minutes.")
        _clear_auth()
        # Also clear the persisted chat history so it doesn't survive a session restart
        _clear_chat_history_from_db(caller_key)
        st.session_state["session_expired_reason"] = "idle_timeout"
        st.rerun()
        return False

    # 2. Absolute Session Ceiling Check
    if now - login_t > MAX_SESSION_SECONDS:
        logger.warning("Session terminated: absolute session ceiling (12h) reached.")
        _clear_auth()
        st.session_state["session_expired_reason"] = "max_session"
        st.rerun()
        return False

    # Update activity timestamp on user interaction/rerun
    st.session_state["last_activity"] = now
    return True


def _get_authenticated_roles() -> list[str]:
    roles = st.session_state.get("app_roles") or []
    if isinstance(roles, str):
        roles = [r.strip() for r in roles.split(",") if r.strip()]
    return [str(role).strip().lower() for role in roles if str(role).strip()]


def _has_any_role(required_roles: list[str]) -> bool:
    if not required_roles:
        return True
    current_roles = set(_get_authenticated_roles())
    return any(role.lower() in current_roles for role in required_roles)


def _render_sidebar_navigation() -> None:
    """Render sidebar navigation after server-side role validation."""
    nav_items = [
        ("Workspace", []),
        ("Documents", ["admin", "editor", "viewer"]),
        ("Admin", ["admin"]),
        ("Governance", ["admin", "compliance"]),
    ]
    with st.sidebar:
        st.title("Navigation")
        for label, required_roles in nav_items:
            if label == "Workspace" or _has_any_role(required_roles):
                st.page_link(f"#{label.lower()}", label=label)


def _refresh_id_token_sync(refresh_token: str) -> Optional[dict]:
    """Exchange a refresh token with Google OAuth 2.0 to silently mint a fresh ID token."""
    import httpx
    client_id = _secret("GOOGLE_CLIENT_ID")
    client_secret = _secret("GOOGLE_CLIENT_SECRET")
    if not client_id or not refresh_token:
        return None

    data = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": client_id,
    }
    if client_secret:
        data["client_secret"] = client_secret

    try:
        with httpx.Client(timeout=15) as client:
            resp = client.post(
                "https://oauth2.googleapis.com/token",
                data=data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code >= 400:
                logger.warning("Token refresh rejected (%s): %s", resp.status_code, resp.text)
                return None
            return resp.json()
    except Exception as exc:
        logger.warning("Token refresh network failure: %s", exc)
        return None


def _get_browser_cookie(name: str) -> Optional[str]:
    """Read a cookie from incoming HTTP/WebSocket request headers via st.context.cookies."""
    try:
        if hasattr(st, "context") and hasattr(st.context, "cookies"):
            return st.context.cookies.get(name)
    except Exception as exc:
        logger.debug("Cookie read failed for %s: %s", name, exc)
    return None


def _restore_session_from_cookie() -> bool:
    """
    Attempt to rehydrate an authenticated session from the HMAC-signed browser cookie.
    Survives browser reloads (F5) and restores session_state without signing in again.
    """
    if _is_authenticated():
        return True

    if st.session_state.get("_just_signed_out"):
        return False

    cookie_val = _get_browser_cookie(SESSION_COOKIE_NAME)
    if not cookie_val:
        return False

    session_data = decode_session_cookie(cookie_val)
    if not session_data or not isinstance(session_data, dict):
        return False

    now = _time.time()
    last_act = session_data.get("last_activity", now)
    login_t = session_data.get("login_time", now)

    # 1. Inactivity check (15 mins)
    if now - last_act > IDLE_TIMEOUT_SECONDS:
        logger.info("Cookie session rejected: inactive for > 15m")
        st.session_state["session_expired_reason"] = "idle_timeout"
        st.session_state["_cookie_to_clear"] = True
        return False

    # 2. Absolute session ceiling (12h)
    if now - login_t > MAX_SESSION_SECONDS:
        logger.info("Cookie session rejected: exceeded 12h ceiling")
        st.session_state["session_expired_reason"] = "max_session"
        st.session_state["_cookie_to_clear"] = True
        return False

    id_token = session_data.get("id_token", "")
    token_exp = session_data.get("token_exp", 0)
    refresh_token = session_data.get("refresh_token", "")

    # 3. Check if ID token is close to expiry or expired (within 60s of exp)
    if token_exp and (now >= token_exp - 60):
        if refresh_token:
            refreshed = _refresh_id_token_sync(refresh_token)
            if refreshed and "id_token" in refreshed:
                id_token = refreshed["id_token"]
                try:
                    p = verify_google_token(id_token)
                    token_exp = p.get("exp", 0)
                    session_data["roles"] = extract_roles(p)
                except Exception as exc:
                    logger.debug("Silent token refresh verification failed: %s", exc)
                session_data["id_token"] = id_token
                session_data["token_exp"] = token_exp
                st.session_state["_cookie_to_set"] = encode_session_cookie(
                    session_data, ttl_seconds=int(max(0, MAX_SESSION_SECONDS - (now - login_t)))
                )
            else:
                logger.warning("Silent token refresh during session restoration failed")
                st.session_state["_cookie_to_clear"] = True
                return False
        else:
            st.session_state["_cookie_to_clear"] = True
            return False

    # Rehydrate session state
    st.session_state["authenticated"] = True
    st.session_state["id_token"] = id_token
    st.session_state["access_token"] = session_data.get("access_token", "")
    st.session_state["refresh_token"] = refresh_token
    st.session_state["token_exp"] = token_exp
    st.session_state["token_iat"] = session_data.get("token_iat", 0)
    st.session_state["auth_time"] = session_data.get("auth_time", now)
    st.session_state["login_time"] = login_t
    st.session_state["last_activity"] = now
    st.session_state["user_sub"] = session_data.get("sub")
    st.session_state["user_email"] = session_data.get("email", "")
    st.session_state["user_name"] = session_data.get("name", "")
    st.session_state["user_picture"] = session_data.get("picture", "")
    st.session_state["app_roles"] = session_data.get("roles", [])
    logger.info("Session restored from secure browser cookie for %s", session_data.get("email"))
    return True


def _refresh_rag_modules() -> None:
    """Reload hot-deployed RAG modules that may be stale in a long-lived process.

    Streamlit Cloud reruns ``streamlit_app.py`` on each commit without always
    restarting the Python worker, so modules imported by an older revision stay
    cached in ``sys.modules``. Reloading them in dependency order prevents
    ImportErrors such as ``answer_improver`` importing new helpers that the
    cached ``governance_guard`` does not yet expose.
    """
    for module_name in (
        "app.rag.scripture_qa",
        "app.rag.scripture",
        "app.services.governance_guard",
        "app.rag.answer_improver",
    ):
        module = sys.modules.get(module_name)
        if module is None:
            continue
        try:
            importlib.reload(module)
        except Exception as exc:
            logger.warning("Could not reload %s: %s", module_name, exc)


def _render_session_tracker_component() -> None:
    """Inject client-side DOM activity monitor and session cookie syncer into the browser."""
    cookie_to_set = st.session_state.pop("_cookie_to_set", None)
    set_cookie_js = ""
    if cookie_to_set:
        set_cookie_js = f"""
            try {{
                const cVal = "{cookie_to_set}";
                const maxAge = {MAX_SESSION_SECONDS};
                const cookieStr = (
                    "{SESSION_COOKIE_NAME}=" + cVal
                    + "; path=/; max-age=" + maxAge + "; SameSite=Lax"
                );
                document.cookie = cookieStr;
                if (window.parent && window.parent.document) {{
                    window.parent.document.cookie = cookieStr;
                    try {{
                        window.parent.localStorage.setItem("{SESSION_COOKIE_NAME}", cVal);
                    }} catch(e) {{}}
                }}
            }} catch(e) {{
                console.error("[SessionTracker] Cookie write error:", e);
            }}
        """

    collapse_sidebar_js = ""
    if not st.session_state.get("_sidebar_default_collapse_done"):
        st.session_state["_sidebar_default_collapse_done"] = True
        collapse_sidebar_js = """
            try {
                const pWin = (window.parent && window.parent.localStorage)
                    ? window.parent : window;
                const pDoc = (window.parent && window.parent.document)
                    ? window.parent.document : document;

                // Persist "collapsed" for every Streamlit sidebar-state key.
                function persistCollapsed() {
                    try {
                        const keys = [];
                        for (let i = 0; i < pWin.localStorage.length; i++) {
                            const key = pWin.localStorage.key(i);
                            if (key && key.indexOf("stSidebarCollapsed-") === 0) {
                                keys.push(key);
                            }
                        }
                        keys.forEach(function (key) {
                            pWin.localStorage.setItem(key, "true");
                        });
                    } catch (e) {}
                }

                function collapseSidebarIfOpen() {
                    try {
                        const sidebar = pDoc.querySelector('[data-testid="stSidebar"]');
                        if (!sidebar || sidebar.getAttribute("aria-expanded") !== "true") {
                            return true;
                        }
                        const btn = pDoc.querySelector(
                            '[data-testid="stSidebarCollapseButton"] button'
                        ) || pDoc.querySelector('[data-testid="stSidebarCollapseButton"]');
                        if (btn) {
                            btn.click();
                            persistCollapsed();
                            return true;
                        }
                    } catch (e) {}
                    return false;
                }

                if (!collapseSidebarIfOpen()) {
                    let tries = 0;
                    const timer = setInterval(function () {
                        tries += 1;
                        if (collapseSidebarIfOpen() || tries > 100) {
                            clearInterval(timer);
                        }
                    }, 100);
                }
            } catch (e) {}
        """

    st.iframe(
        f"""
        <script>
        (function() {{
            {set_cookie_js}

            // Streamlit persists the sidebar open/closed choice in localStorage
            // (key `stSidebarCollapsed-*`), which overrides
            // initial_sidebar_state="collapsed". On the first render of a new
            // browser session, force the sidebar closed so it starts collapsed
            // by default; the user can still open it afterwards.
            {collapse_sidebar_js}

            let lastActivity = Date.now();
            const IDLE_LIMIT_MS = 15 * 60 * 1000; // 15 mins
            const WARN_LIMIT_MS = 13 * 60 * 1000; // 13 mins
            let warned = false;

            function onActivity() {{
                lastActivity = Date.now();
                warned = false;
            }}

            ['mousedown', 'keydown', 'scroll', 'touchstart'].forEach(function(evt) {{
                try {{
                    window.parent.document.addEventListener(evt, onActivity, {{ passive: true }});
                }} catch(e) {{}}
                document.addEventListener(evt, onActivity, {{ passive: true }});
            }});

            setInterval(function() {{
                const idle = Date.now() - lastActivity;
                if (idle >= WARN_LIMIT_MS && !warned) {{
                    warned = true;
                    console.warn(
                        "[SessionIdleManager] Warning: 2 minutes remaining "
                        + "before inactivity timeout."
                    );
                }}
                if (idle >= IDLE_LIMIT_MS) {{
                    console.error(
                        "[SessionIdleManager] Inactivity limit reached (15m). "
                        + "Terminating session."
                    );
                    try {{
                        const clearCookie = (
                            "{SESSION_COOKIE_NAME}=; path=/; max-age=0; SameSite=Lax"
                        );
                        document.cookie = clearCookie;
                        if (window.parent && window.parent.document) {{
                            window.parent.document.cookie = clearCookie;
                            try {{
                            window.parent.localStorage.removeItem("{SESSION_COOKIE_NAME}");
                        }} catch(e) {{}}
                        }}
                    }} catch(e) {{}}
                    window.parent.location.reload();
                }}
            }}, 5000);
        }})();
        </script>
        """,
        height=1,
        width=1,
    )


# ---------------------------------------------------------------------------
# UI Sections
# ---------------------------------------------------------------------------


def _render_sign_in_page() -> None:
    """Show the sign-in card when the user is not authenticated."""
    # Clear cookie in browser if sign-out or session expiration occurred
    if st.session_state.pop("_cookie_to_clear", None):
        st.iframe(
            f"""
            <script>
            (function() {{
                try {{
                    const clearCookie = "{SESSION_COOKIE_NAME}=; path=/; max-age=0; SameSite=Lax";
                    document.cookie = clearCookie;
                    if (window.parent && window.parent.document) {{
                        window.parent.document.cookie = clearCookie;
                        try {{
                            window.parent.localStorage.removeItem("{SESSION_COOKIE_NAME}");
                        }} catch(e) {{}}
                    }}
                }} catch(e) {{}}
            }})();
            </script>
            """,
            height=1,
            width=1,
        )

    # Check if user was signed out by SessionIdleManager
    expired_reason = st.session_state.pop("session_expired_reason", None)
    if expired_reason == "idle_timeout":
        st.warning(
            "⚠️ **Session Terminated:** You have been automatically signed out due to "
            "15 minutes of inactivity (SOC-2 / HIPAA compliance mandate). Please sign in again."
        )
    elif expired_reason == "max_session":
        st.warning(
            "⚠️ **Session Terminated:** Maximum session duration (12 hours) reached. Please sign "
            "in again."
        )

    # Check whether Google OAuth is strictly required
    google_auth_required = _is_google_auth_required()

    if google_auth_required:
        st.markdown(
            '<div style="text-align:center;padding:2rem 0">'
            "<h1>🕊️ Christian Faith & Knowledge Advisory RAG</h1>"
            '<p style="color:gray">Secure biblical and spiritual knowledge guidance powered by '
            'Zero-Trust RBAC. Sign in with your Google account.</p>'
            "</div>",
            unsafe_allow_html=True,
        )
        st.divider()

        col_l, col_c, col_r = st.columns([1, 2, 1])
        with col_c:
            client_id = _secret("GOOGLE_CLIENT_ID")
            if not client_id:
                st.error(
                    "**GOOGLE_CLIENT_ID** is not configured.\n\n"
                    "Add it to your `.env` file or Streamlit secrets."
                )
                return

            try:
                auth_url, code_verifier, state = build_authorization_url(
                    redirect_uri=_get_redirect_uri(),
                )
                # Store in server-side dict — survives the browser round-trip to Google.
                _pkce_store_put(state, code_verifier)
            except Exception as exc:
                st.error(f"Failed to build authorization URL: {exc}")
                return

            # Same-tab sign-in: navigate the current window/tab to Google OAuth.
            # Google redirects back to this app's redirect URI with the auth code,
            # so the user stays in the same tab throughout the OAuth flow.
            st.markdown(
                f"""
                <a href="{auth_url}"
                   style="display:inline-block;width:100%;padding:0.5rem 1rem;"
                   class="signin-button">
                    🔐 Sign in with Google
                </a>
                <style>
                .signin-button {{
                    border:none;
                    border-radius:0.5rem;
                    background-color:#ff4b4b;
                    color:white;
                    text-align:center;
                    text-decoration:none;
                    font-size:1rem;
                    font-weight:600;
                    cursor:pointer;
                }}
                </style>
                """,
                unsafe_allow_html=True,
            )
    else:
        # Development / Permissive RBAC Simulator mode
        st.markdown(
            '<div style="text-align:center;padding:1.5rem 0">'
            "<h1>🕊️ Christian Faith & Knowledge Advisory RAG</h1>"
            '<span style="background-color:#ffeeba;color:#856404;padding:4px 10px;border-radius:'
            '12px;font-size:0.85rem;font-weight:600;">'
            "DEVELOPMENT ADVISORY SIMULATOR (REQUIRE_GOOGLE_AUTH=false)"
            "</span>"
            '<p style="color:gray;margin-top:0.5rem">'
            "Google OAuth is disabled for this environment. Select user ministry and application "
            "roles below to evaluate zero-trust spiritual knowledge advisory retrieval."
            "</p>"
            "</div>",
            unsafe_allow_html=True,
        )
        st.divider()

        col_l, col_c, col_r = st.columns([1, 2, 1])
        with col_c:
            with st.form("dev_login_form"):
                dev_email = st.text_input(
                    "👤 Test User Identity (Email)",
                    value="dev-engineer@enterprise.internal",
                    help="Simulated email identity for audit trails and RBAC evaluation.",
                )

                sorted_roles = sorted(list(KNOWN_ROLES))
                selected_roles = st.multiselect(
                    "🔑 Application Roles",
                    options=sorted_roles,
                    default=["engineer"],
                    help=(
                        "Roles that will be evaluated directly against PostgreSQL allowed_roles "
                        "arrays."
                    ),
                )

                custom_role = st.text_input(
                    "➕ Add Custom Role (Optional)",
                    placeholder="e.g. security_auditor",
                    help="Add any additional or non-standard role claim.",
                )

                submitted = st.form_submit_button(
                    "🚀 Enter Knowledge Workspace",
                    type="primary",
                    width="stretch",
                )

                if submitted:
                    effective_roles = list(selected_roles)
                    if custom_role and custom_role.strip():
                        clean_custom = custom_role.strip().lower()
                        if clean_custom not in effective_roles:
                            effective_roles.append(clean_custom)

                    now = _time.time()
                    st.session_state["authenticated"] = True
                    st.session_state["id_token"] = "mock-dev-token-require-google-auth-false"  # noqa: S105
                    st.session_state["access_token"] = "mock-dev-access-token"  # noqa: S105
                    st.session_state["refresh_token"] = ""
                    st.session_state["token_exp"] = now + MAX_SESSION_SECONDS
                    st.session_state["token_iat"] = now
                    st.session_state["auth_time"] = now
                    st.session_state["login_time"] = now
                    st.session_state["last_activity"] = now
                    st.session_state["user_sub"] = f"dev-user-{dev_email}"
                    st.session_state["user_email"] = dev_email
                    st.session_state["user_name"] = (
                        dev_email.split("@")[0].replace(".", " ").title()
                    )
                    st.session_state["user_picture"] = ""
                    st.session_state["app_roles"] = effective_roles
                    st.session_state.pop("_just_signed_out", None)
                    st.rerun()

    st.divider()
    st.markdown(
        """
        <div style="text-align: center; color: #888888; font-size: 0.85rem; padding-top: 0.5rem;">
            Architected by <b>Ken Wong</b> |
            <a href="https://linkedin.com/in/kenwong-architect" target="_blank"
               style="color: inherit; text-decoration: underline;">LinkedIn</a> |
            <a href="https://github.com/Kenono2000/enterprise-rag-pgvector-rbac" target="_blank"
               style="color: inherit; text-decoration: underline;">GitHub</a>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _render_user_header() -> None:
    """Show the signed-in user's identity in the sidebar."""
    with st.sidebar:
        picture = st.session_state.get("user_picture", "")
        name = st.session_state.get("user_name", "")
        email = st.session_state.get("user_email", "")
        roles = st.session_state.get("app_roles", [])
        if not roles and email:
            roles = extract_roles({"sub": st.session_state.get("user_sub", ""), "email": email})
            logger.info("Extracted roles 2: %s", roles)
            st.session_state["app_roles"] = roles

        if picture:
            st.image(picture, width=64)
        st.markdown(f"**{name}**")
        st.caption(email)
        qg_context_options = [
            "default",
            "customer_support",
            "sales_marketing",
            "internal_hr",
            "medical",
            "legal",
            "Christian",
        ]
        st.selectbox(
            "Quality Gate Context",
            options=qg_context_options,
            index=qg_context_options.index("Christian"),
            key="quality_gate_context",
        )
        st.divider()
        # Fresh-start control: wipes both the visible transcript and the persisted
        # advisory_chat checkpoint (two-step confirm — erasure is irreversible).
        if st.session_state.get("_new_chat_armed"):
            if st.button(
                "⚠️ Yes, erase conversation",
                key="btn_new_chat_confirm",
                width="stretch",
            ):
                caller = (
                    st.session_state.get("user_email")
                    or st.session_state.get("user_sub")
                    or "anonymous"
                )
                try:
                    run_async(
                        asyncio.wait_for(
                            DatabaseManager.save_workflow_checkpoint(
                                thread_id=f"chat_history:{caller}",
                                checkpoint_id="latest",
                                checkpoint_payload={"messages": []},
                                metadata={
                                    "caller_id": caller,
                                    "messages_count": 0,
                                },
                                checkpoint_ns="advisory_chat",
                            ),
                            timeout=10.0,
                        )
                    )
                except Exception as exc:
                    logger.warning("Chat reset: could not clear checkpoint: %s", exc)
                st.session_state.messages = []
                st.session_state.pop("_new_chat_armed", None)
                st.rerun()
            st.caption("Permanently clears the saved conversation.")
        elif st.button(
            "🧹 New Chat",
            key="btn_new_chat",
            width="stretch",
            help="Start a fresh conversation.",
        ):
            st.session_state["_new_chat_armed"] = True
            st.rerun()
        st.divider()
        st.markdown("**Application Roles**")
        google_auth_required = _is_google_auth_required()
        if not google_auth_required:
            sorted_known = sorted(list(KNOWN_ROLES))
            # Merge current roles with known roles for multi-select options
            all_opts = sorted(list(set(sorted_known + roles)))
            new_roles = st.multiselect(
                "Modify Active Roles (Dev Mode)",
                options=all_opts,
                default=roles if all(r in all_opts for r in roles) else sorted_known[:1],
                help="Switch roles live to simulate different access levels without logging out.",
                key="dev_sidebar_role_select",
            )
            if new_roles != roles:
                st.session_state["app_roles"] = new_roles
                st.rerun()
        else:
            if roles:
                for r in roles:
                    st.badge(r, icon="🔑")
            else:
                st.warning("No application roles assigned.\nContact your administrator.")

        st.divider()
        if google_auth_required:
            with st.expander("🔑 Copy Google ID Token"):
                st.code(st.session_state.get("id_token", ""), language="text")
                st.caption("Paste into Swagger UI (`/docs`) → **Authorize** button.")

            st.divider()
            st.markdown("**⏱️ Session & Token Security**")
            now = _time.time()
            token_exp = st.session_state.get("token_exp", 0)
            mins_left = max(0, int((token_exp - now) / 60)) if token_exp else 60
            login_mins_ago = int((now - st.session_state.get("login_time", now)) / 60)

            st.caption(f"• **Session**: Active ({login_mins_ago}m elapsed)")
            st.caption(f"• **ID Token TTL**: ~{mins_left}m remaining")
            st.caption("• **Idle Timeout**: 15m limit (SOC-2)")
        else:
            with st.expander("🛠️ Dev Mode Active"):
                st.caption(
                    "Google authentication is disabled (`REQUIRE_GOOGLE_AUTH=false`). "
                    "Use the role picker above to simulate any RBAC access level in realtime."
                )


        if st.session_state.get("refresh_token"):
            st.caption("• **Refresh Token**: Stored (Offline Access)")
            if st.button("🔄 Silent Token Refresh", width="stretch"):
                with st.spinner("Exchanging refresh token for fresh ID token..."):
                    refreshed = _refresh_id_token_sync(st.session_state["refresh_token"])
                    if refreshed and "id_token" in refreshed:
                        new_id = refreshed["id_token"]
                        payload = verify_google_token(new_id)
                        st.session_state["id_token"] = new_id
                        st.session_state["token_exp"] = payload.get("exp", 0)
                        st.session_state["app_roles"] = extract_roles(payload)
                        now_t = _time.time()
                        st.session_state["last_activity"] = now_t
                        st.session_state["_cookie_to_set"] = encode_session_cookie({
                            "sub": st.session_state.get("user_sub"),
                            "email": st.session_state.get("user_email"),
                            "name": st.session_state.get("user_name"),
                            "picture": st.session_state.get("user_picture"),
                            "roles": st.session_state.get("app_roles", []),
                            "id_token": new_id,
                            "access_token": st.session_state.get("access_token", ""),
                            "refresh_token": st.session_state.get("refresh_token", ""),
                            "token_exp": payload.get("exp", 0),
                            "token_iat": payload.get("iat", 0),
                            "auth_time": st.session_state.get("auth_time", now_t),
                            "login_time": st.session_state.get("login_time", now_t),
                            "last_activity": now_t,
                        }, ttl_seconds=MAX_SESSION_SECONDS)
                        st.success("✅ ID token refreshed silently!")
                        st.rerun()
                    else:
                        st.error("Failed to refresh token: server rejected grant.")

        # Token Budget & Managed Quota Sidebar
        caller_key = st.session_state.get(
            "user_email"
        ) or st.session_state.get("user_sub") or "anonymous"
        st.divider()
        st.markdown("**📊 Token Budget & Managed Limit**")
        try:
            limits = run_async(DatabaseManager.get_token_managed_limits(caller_key))
            limit_info = limits[0] if limits else None
        except Exception:
            limit_info = None

        cur_tok = int(
            limit_info["current_tokens"]
        ) if limit_info else st.session_state.get("token_usage_cached", 0)
        max_tok = int(limit_info["max_budget_tokens"]) if limit_info else 50000
        enforce = bool(limit_info["enforce_limit"]) if limit_info else False
        blocked = bool(limit_info["is_blocked"]) if limit_info else False

        pct = min(1.0, cur_tok / max(1, max_tok))
        st.progress(pct, text=f"Used: {cur_tok:,} / {max_tok:,} tokens ({int(pct*100)}%)")

        if blocked:
            st.error("⛔ Token consumption turned OFF (Limit reached or blocked)")
        elif pct >= 0.9:
            st.warning("⚠️ Approaching managed token limit")
        else:
            st.caption(f"Remaining budget: **{max(0, max_tok - cur_tok):,}** tokens")

        with st.expander("⚙️ Token Consumption Controls", expanded=False):
            new_enforce = st.toggle(
                "Enforce Managed Limit",
                value=enforce,
                help="Turn OFF to allow unthrottled token consumption beyond the managed limit.",
                key="token_enforce_toggle",
            )
            new_blocked = st.toggle(
                "Emergency Kill-Switch (Block Tokens)",
                value=blocked,
                help=(
                    "Turn ON to immediately shut off all token consumption "
                    "and lock the chat input."
                ),
                key="token_killswitch_toggle",
            )
            if (new_enforce != enforce) or (new_blocked != blocked):
                run_async(DatabaseManager.set_token_managed_limit(
                    caller_id=caller_key,
                    enforce_limit=new_enforce,
                    is_blocked=new_blocked,
                ))
                st.rerun()

            if st.button("🔄 Reset Token Counter", width="stretch"):
                run_async(DatabaseManager.reset_token_usage(caller_key))
                st.success("Token usage reset to 0.")
                st.rerun()

        # Real-time token ledger audit: every recorded consumption event for this
        # caller, straight from `token_consumption_ledger` (surfaced so operators
        # can audit spend without leaving the UI or querying the API).
        with st.expander("🧾 Token Ledger Audit (latest 20 events)", expanded=False):
            try:
                ledger_rows = run_async(
                    DatabaseManager.get_token_usage_ledger(caller_id=caller_key, limit=20)
                )
            except Exception as exc:
                ledger_rows = []
                st.caption(f"Ledger unavailable: {exc}")
            if ledger_rows:
                st.dataframe(
                    [
                        {
                            "time (UTC)": str(r.get("created_at", ""))[:19],
                            "operation": r.get("operation_type", ""),
                            "model": r.get("model", ""),
                            "prompt": int(r.get("prompt_tokens") or 0),
                            "completion": int(r.get("completion_tokens") or 0),
                            "total": int(r.get("total_tokens") or 0),
                        }
                        for r in ledger_rows
                    ],
                    width="stretch",
                    hide_index=True,
                )
                _audited_total = sum(int(r.get("total_tokens") or 0) for r in ledger_rows)
                st.caption(
                    f"{len(ledger_rows)} audited events · {_audited_total:,} tokens in view"
                )
            else:
                st.caption("No token consumption events recorded for this caller yet.")

        st.divider()
        if st.button("Sign out", width="stretch"):
            _clear_auth()
            st.rerun()


def _format_human_title(slug: str) -> str:
    """Convert a document slug like 'the-treadmill' into a human-readable title 'The Treadmill'."""
    cleaned = (slug or "").replace("-", " ").replace("_", " ").strip()
    return cleaned.title() if cleaned else "Untitled Document"


def _clean_for_display(text: str) -> str:
    """Strip inline source annotations so an answer reads as natural conversation.

    Removes raw ``[Doc: <Title>, Chunk <n>]`` markers (single and semicolon-
    separated compound forms) and any already-rendered ``(Source: ...)`` /
    ``(Sources: ...)`` labels, then tidies the whitespace and punctuation those
    removals leave behind. Provenance is unaffected: the grounding gate consumes
    the un-stripped text separately (it parses the markers for its citation
    score), and full source details still render in the 'Sources & Citations'
    expander. Idempotent, so it is safe to re-apply on reload/legacy history.
    """
    if not text:
        return text
    import re

    # Raw citation markers — the grounding pipeline keeps these; we only hide them.
    text = re.sub(r"\[Doc:[^\]\n]*?\]", "", text, flags=re.IGNORECASE)
    # Already-rendered human labels, e.g. *(Source: X)* / *(Sources: X; Y)*.
    # The colon is required so legitimate prose like "(source of strength)" survives.
    text = re.sub(r"\*{0,2}\(Sources?:[^)]*\)\*{0,2}", "", text, flags=re.IGNORECASE)
    # Tidy artifacts left by the removals above.
    text = re.sub(r"[ \t]{2,}", " ", text)        # collapse runs of spaces
    text = re.sub(r" +([,.;:!?])", r"\1", text)     # space before punctuation
    text = re.sub(r"\(\s*\)", "", text)              # empty parentheses
    text = re.sub(r"[ \t]+(\n)", r"\1", text)       # trailing spaces at line end
    text = re.sub(r"\n{3,}", "\n\n", text)          # collapse excess blank lines
    return text.strip()


def _stream_into_slot(slot, token_iter, refresh_chars: int = 35) -> str:
    """Consume a token stream into an ``st.empty()`` placeholder and return the full text.

    Unlike ``st.write_stream``, the slot can be re-rendered afterwards so the final
    polished answer (governance-sanitized, citation markers humanized) replaces the
    raw streamed tokens instead of leaving them visible in the chat bubble.
    Intermediate renders are throttled to ~word-granular batches to stay smooth.
    """
    buf = ""
    last_rendered = 0
    for chunk in token_iter:
        if not chunk:
            continue
        buf += chunk
        if len(buf) - last_rendered >= refresh_chars:
            slot.markdown(buf)
            last_rendered = len(buf)
    return buf


def _get_ui_copy(context_key: str) -> dict:
    """Return UI title, headers, and greeting copy tailored to the selected audience/context type.
    """
    key = (context_key or "default").strip().lower()
    mapping = {
        "christian": {
            "title": "🕊️ Christian Faith & Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & Pastoral Access",
            "dev_identity_header": "👤 1. Identity & Pastoral Access",
            "system_name": "Christian Faith & Knowledge Advisory System",
            "consultation_header": "📖 Faith & Knowledge Advisory Consultation",
            "advisor_role": "Christian Knowledge Advisor",
            "greeting_body": (
                "I am here to provide thoughtful, well-researched, and spiritually grounded "
                "insights drawn from authorized scriptures, theological documents, and "
                "discipleship teachings."
            ),
            "greeting_prompt": (
                "How may I assist you in your journey of faith, purpose, or study today?"
            ),
        },
        "customer_support": {
            "title": "🎧 Customer Support Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & Support Access",
            "dev_identity_header": "👤 1. Identity & Support Access",
            "system_name": "Customer Support Knowledge Advisory System",
            "consultation_header": "💬 Customer Support Consultation",
            "advisor_role": "Customer Support Advisor",
            "greeting_body": (
                "I am here to provide empathetic, accurate, and actionable answers drawn from your "
                "authorized support documentation and troubleshooting guides."
            ),
            "greeting_prompt": "How may I help resolve your question or support case today?",
        },
        "sales_marketing": {
            "title": "📣 Sales & Marketing Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & Commercial Access",
            "dev_identity_header": "👤 1. Identity & Commercial Access",
            "system_name": "Sales & Marketing Knowledge Advisory System",
            "consultation_header": "📊 Sales & Marketing Consultation",
            "advisor_role": "Sales & Marketing Advisor",
            "greeting_body": (
                "I am here to provide clear, compelling, and accurate insights drawn from your "
                "authorized product briefs, playbooks, and market materials."
            ),
            "greeting_prompt": (
                "What campaign, positioning, or product question can I assist you with today?"
            ),
        },
        "internal_hr": {
            "title": "🤝 Internal HR Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & HR Access",
            "dev_identity_header": "👤 1. Identity & HR Access",
            "system_name": "Internal HR Knowledge Advisory System",
            "consultation_header": "📋 HR Policy & People Consultation",
            "advisor_role": "Internal HR Knowledge Advisor",
            "greeting_body": (
                "I am here to provide supportive, clear, and policy-aware guidance drawn from your "
                "authorized HR handbooks and workplace documents."
            ),
            "greeting_prompt": (
                "How may I assist you with workplace policies or people guidance today?"
            ),
        },
        "medical": {
            "title": "🩺 Medical Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & Clinical Access",
            "dev_identity_header": "👤 1. Identity & Clinical Access",
            "system_name": "Medical Knowledge Advisory System",
            "consultation_header": "🔬 Medical Knowledge Consultation",
            "advisor_role": "Medical Knowledge Advisor",
            "greeting_body": (
                "I am here to provide precise, calm, and compassionate insights drawn from your "
                "authorized clinical and medical reference documents."
            ),
            "greeting_prompt": (
                "What medical or clinical reference question may I assist you with today?"
            ),
        },
        "legal": {
            "title": "⚖️ Legal Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & Legal Access",
            "dev_identity_header": "👤 1. Identity & Legal Access",
            "system_name": "Legal Knowledge Advisory System",
            "consultation_header": "📜 Legal & Compliance Consultation",
            "advisor_role": "Legal Knowledge Advisor",
            "greeting_body": (
                "I am here to provide careful, precise, and objective insights drawn from your "
                "authorized legal, regulatory, and compliance documents."
            ),
            "greeting_prompt": "What legal or compliance question may I assist you with today?",
        },
    }
    return mapping.get(
        key,
        {
            "title": "🛡️ Enterprise Zero-Trust Knowledge Advisory RAG",
            "identity_header": "🔐 1. Identity & RBAC Access",
            "dev_identity_header": "👤 1. Identity & RBAC Access",
            "system_name": "Enterprise Knowledge Advisory System",
            "consultation_header": "📚 Knowledge Advisory Consultation",
            "advisor_role": "Enterprise Knowledge Advisor",
            "greeting_body": (
                "I am here to provide warm, thoughtful, and well-grounded insights drawn from your "
                "authorized knowledge base."
            ),
            "greeting_prompt": "How may I assist you with your question or research today?",
        },
    )


# ---------------------------------------------------------------------------
# Chat-input screening (replaces AST parse on free-form user questions)
# ---------------------------------------------------------------------------
# AST parsing is the wrong tool for natural-language chat: `ast.parse` raises a
# SyntaxError on anything that isn't valid Python, and the previous code filtered
# those syntax errors out, so a question like "what is going on with my life? exec"
# passed through untouched. Instead, screen the raw prompt for dangerous dynamic
# execution keywords / patterns directly.
_FORBIDDEN_EXEC_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bexec\b"),            # exec (bare keyword or call)
    re.compile(r"\beval\b"),            # eval (bare keyword or call)
    re.compile(r"\b__import__\b"),      # __import__ (bare keyword or call)
    re.compile(r"\bcompile\b"),         # compile (bare keyword or call)
    re.compile(r"\bos\.system\b"),      # os.system
    re.compile(r"\bos\.popen\b"),       # os.popen
    re.compile(r"\bos\.execl\b"),       # os.execl
    re.compile(r"\bos\.execvp\b"),      # os.execvp
    re.compile(r"\bsubprocess\."),      # subprocess.*
    re.compile(r"\bgetattr\b"),         # getattr(..., "exec")
)


def _screen_chat_prompt(text: str) -> List[str]:
    """Return a list of forbidden dynamic-execution terms found in a chat question.

    This is a keyword/pattern screen over raw user text — not an AST parse — so
    natural-language questions are checked for dangerous code-execution intent
    without requiring the input to be valid Python.
    """
    if not text:
        return []
    hits: List[str] = []
    for pat in _FORBIDDEN_EXEC_PATTERNS:
        if pat.search(text):
            hits.append(pat.pattern)
    return hits


def _render_rag_interface() -> None:
    """Main RAG search UI — only shown when authenticated."""
    roles: list[str] = st.session_state.get("app_roles", [])
    if not roles and st.session_state.get("user_email"):
        roles = extract_roles({"sub": st.session_state.get(
            "user_sub",
            ""
        ), "email": st.session_state.get
        ("user_email")})
        logger.info("Extracted roles 3: %s", roles)
        st.session_state["app_roles"] = roles


    # Inject mobile-responsive and minimal-whitespace styles
    st.markdown(
        """
        <style>
        /* Ensure sidebar collapse and expand toggle button is always prominently visible */
        [data-testid="stSidebarCollapseButton"] button,
        [data-testid="collapsedControl"] button,
        button[kind="header"] {
            visibility: visible !important;
            opacity: 1 !important;
            display: inline-flex !important;
            color: #31333F !important;
            background-color: rgba(240, 242, 246, 0.8) !important;
            border-radius: 6px !important;
            border: 1px solid rgba(0, 0, 0, 0.15) !important;
            z-index: 999999 !important;
        }
        [data-testid="stSidebarCollapseButton"] svg,
        [data-testid="collapsedControl"] svg,
        button[kind="header"] svg {
            fill: #31333F !important;
            color: #31333F !important;
            stroke: #31333F !important;
        }
        [data-testid="stSidebarCollapseButton"] {
            display: block !important;
            visibility: visible !important;
            opacity: 1 !important;
            z-index: 999999 !important;
        }
        .block-container {
            max-width: 800px;
            padding-top: 3.5rem !important;
            padding-bottom: 2rem !important;
            margin-left: auto;
            margin-right: auto;
        }
        /* Reasonable gap between Streamlit blocks */
        div[data-testid="stVerticalBlock"] > div {
            gap: 0.6rem !important;
        }
        div[data-testid="stVerticalBlock"] {
            gap: 0.6rem !important;
        }
        /* Headers and title with clean, balanced breathing room */
        h1 {
            margin-top: 1rem !important;
            margin-bottom: 1rem !important;
            padding-top: 0 !important;
            padding-bottom: 0 !important;
            font-size: 1.65rem !important;
            line-height: 1.35 !important;
            word-break: break-word;
        }
        /* Top-level section subheaders only; avoid huge margin on headings in chat messages */
        div.block-container > div[data-testid="stVerticalBlock"] > div > h2,
        div.block-container > div[data-testid="stVerticalBlock"] > div > h3,
        div.block-container > div[data-testid="stVerticalBlock"] > div > [data-testid="stHeading"] {
            margin-top: 1.25rem !important;
            margin-bottom: 1.25rem !important;
            padding-top: 0 !important;
            padding-bottom: 0 !important;
            font-size: 1.25rem !important;
        }
        /* Align chat message avatar and content cleanly and flush to the left */
        .stChatMessage {
            padding-top: 0.6rem !important;
            padding-bottom: 0.6rem !important;
            padding-left: 0 !important;
            margin-left: 0 !important;
            margin-bottom: 0.35rem !important;
            align-items: flex-start !important;
        }
        .stChatMessage [data-testid="stChatMessageAvatarCustom"],
        .stChatMessage [data-testid="stChatMessageAvatar"] {
            margin-top: 0.15rem !important;
            margin-left: 0 !important;
        }
        .stChatMessage [data-testid="stChatMessageContent"] {
            padding-left: 0.5rem !important;
            margin-left: 0 !important;
        }
        /* Remove oversized top margin on first headings or paragraphs inside chat bubbles */
        .stChatMessage [data-testid="stChatMessageContent"] > div:first-child > :first-child {
            margin-top: 0 !important;
            padding-top: 0 !important;
        }
        .stChatMessage [data-testid="stChatMessageContent"] h1,
        .stChatMessage [data-testid="stChatMessageContent"] h2,
        .stChatMessage [data-testid="stChatMessageContent"] h3,
        .stChatMessage [data-testid="stChatMessageContent"] h4 {
            margin-top: 0.2rem !important;
            margin-bottom: 0.4rem !important;
            font-size: 1.15rem !important;
            line-height: 1.3 !important;
        }
        /* Question input and clear action styling */
        .chat-input-controls {
            display: flex;
            justify-content: flex-end;
            margin-bottom: 0.2rem;
            margin-top: 0.5rem;
        }
        .chat-input-controls button {
            background-color: transparent !important;
            border: 1px solid rgba(128, 128, 128, 0.25) !important;
            padding: 2px 10px !important;
            font-size: 0.8rem !important;
            border-radius: 6px !important;
            color: #888 !important;
        }
        .chat-input-controls button:hover {
            color: #e53e3e !important;
            border-color: #e53e3e !important;
        }
        p {
            margin-bottom: 0.5rem !important;
            line-height: 1.5 !important;
        }
        hr {
            margin-top: 0.75rem !important;
            margin-bottom: 0.75rem !important;
        }
        @media (max-width: 768px) {
            .block-container {
                padding-left: 1rem !important;
                padding-right: 1rem !important;
                padding-top: 3.5rem !important;
            }
            h1, h2, h3, h4, [data-testid="stHeading"],
            [data-testid="stMarkdownContainer"] > h1,
            [data-testid="stMarkdownContainer"] > h2,
            [data-testid="stMarkdownContainer"] > h3 {
                text-align: left !important;
                display: block !important;
                width: 100% !important;
            }
            h1 {
                font-size: 1.35rem !important;
                line-height: 1.35 !important;
                margin-top: 0.85rem !important;
                margin-bottom: 0.85rem !important;
                text-align: left !important;
            }
            h2, h3 {
                font-size: 1.2rem !important;
                line-height: 1.3 !important;
                margin-top: 1.1rem !important;
                margin-bottom: 1.1rem !important;
                text-align: left !important;
            }
            .stChatMessage {
                padding-left: 0 !important;
                margin-left: 0 !important;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    ui_copy = _get_ui_copy(st.session_state.get("quality_gate_context", "default"))
    st.title(ui_copy["title"])
    google_auth_required = _is_google_auth_required()
    if google_auth_required:
        with st.expander(ui_copy["identity_header"], expanded=False):
            st.markdown(
                f"Welcome to the **{ui_copy['system_name']}**. "
                "Authenticated via Google OAuth 2.0 PKCE. Your role claims (e.g. `disciple`, "
                "`engineer`) "
                "are enforced **inside the SQL query** — the advisory AI only accesses documents "
                "within your authorized domain."
            )
            st.info(
                f"🔑 **Verified Identity:** `{st.session_state.get('user_email', 'unknown')}`  \n"
                f"📋 **Active Role Claims:** `{roles}`"
            )
    else:
        with st.expander(ui_copy["dev_identity_header"], expanded=False):
            st.markdown(
                "Running in **Development Advisory Simulation Mode** (`REQUIRE_GOOGLE_AUTH=false`)."
                " "
                "Your simulated role claims are enforced **inside the SQL query** — the advisory "
                "AI only retrieves "
                "authorized doctrinal and spiritual knowledge within your active role domain."
            )
            st.info(
                "👤 **Simulated User Identity:** "
                f"`{st.session_state.get('user_email', 'dev-user')}`  \n"
                f"📋 **Active Evaluated Roles:** `{roles}`"
            )


    # -------------------------------------------------------------
    # 2. Interactive Conversational Chat Interface
    # -------------------------------------------------------------
    caller_key = st.session_state.get(
        "user_email"
    ) or st.session_state.get("user_sub") or "anonymous"
    thread_id = f"chat_history:{caller_key}"

    # Load persistent conversation history from database checkpoint on initial load
    if "messages" not in st.session_state:
        try:
            checkpoint = run_async(
                asyncio.wait_for(
                    DatabaseManager.load_workflow_checkpoint(
                        thread_id=thread_id,
                        checkpoint_ns="advisory_chat",
                    ),
                    timeout=3.0,
                )
            )
            if checkpoint and isinstance(checkpoint.get("checkpoint_payload"), dict):
                st.session_state.messages = checkpoint["checkpoint_payload"].get("messages", [])
            else:
                st.session_state.messages = []
        except Exception as exc:
            logger.warning("Could not load persisted chat history: %s: %s", type(exc).__name__, exc)
            st.session_state.messages = []

    st.subheader(ui_copy["consultation_header"])
    st.markdown(
        f"""
        <div style="margin-bottom: 1.5rem;">
            I am your <b>{ui_copy["advisor_role"]}</b>. {ui_copy["greeting_body"]}<br/><br/>
            {ui_copy["greeting_prompt"]}
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        if st.button("🗑️ Clear Chat History", key="clear_chat_sidebar_btn", width="stretch"):
            st.session_state.messages = []
            try:
                run_async(
                    DatabaseManager.save_workflow_checkpoint(
                        thread_id=thread_id,
                        checkpoint_id="latest",
                        checkpoint_payload={"messages": []},
                        metadata={"caller_id": caller_key, "action": "cleared"},
                        checkpoint_ns="advisory_chat",
                    )
                )
            except Exception as exc:
                logger.warning("Could not clear persistent chat history in DB: %s", exc)
            st.rerun()

        st.divider()
        # Opt-in shared team memory: recall cross-agent facts + persist this chat
        # to a shared thread visible to the caller's roles (pgvector-backed, free,
        # self-hosted). Off by default so personal consultations stay private.
        if "shared_memory_enabled" not in st.session_state:
            st.session_state.shared_memory_enabled = False
        st.session_state.shared_memory_enabled = st.toggle(
            "🧠 Share to team memory",
            value=st.session_state.shared_memory_enabled,
            help=(
                "When on, recall shared agent facts to enrich answers and persist this chat to a "
                "shared thread visible to your roles. Off by default (private)."
            ),
        )
        if st.session_state.shared_memory_enabled:
            st.caption((
                "Shared memory is backed by the same PostgreSQL + pgvector database (free, self-"
                "hosted) and is RBAC-pre-filtered to your roles."
            ))
            _sm_status = st.session_state.get("shared_memory_status")
            if _sm_status:
                kind, msg = _sm_status
                if kind == "ok":
                    st.caption(msg)
                else:
                    st.warning(msg)

    # Render chat history
    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            if msg["role"] == "assistant":
                with st.expander("💬 Assistant Response", expanded=True):
                    st.markdown(_clean_for_display(msg["content"]))
            else:
                st.markdown(msg["content"])
            if msg.get("citations"):
                with st.expander("📚 Sources & Citations", expanded=False):
                    st.caption("RRF Score (combining vector similarity + full-text keyword rank)")
                    for cit in sorted(
                        msg["citations"],
                        key=lambda r: float(r.get("rrf_score", r.get("similarity", 0.0))),
                        reverse=True,
                    ):
                        score_str = (
                            f"RRF Score: `{float(cit['rrf_score']):.4f}`"
                            if "rrf_score" in cit
                            else f"Similarity: `{float(cit.get('similarity', 0.0)):.2f}`"
                        )
                        st.markdown((
                            f"- **{_format_human_title(cit.get('title', 'Document'))}** "
                            f"({score_str})"
                        ))
                        st.caption(cit.get("content", "")[:250] + "...")

    # Check token limits and emergency kill-switch state before rendering chat input
    caller_key = st.session_state.get(
        "user_email"
    ) or st.session_state.get("user_sub") or "anonymous"
    token_is_blocked = False
    block_reason = None
    try:
        allowed, cur_tok, max_tok, enforce, err_reason = run_async(
            DatabaseManager.check_token_limit(caller_key, requested_tokens=0)
        )
        if not allowed:
            token_is_blocked = True
            block_reason = err_reason or "Token consumption is turned OFF."
    except Exception as exc:
        logger.debug("Pre-chat token limit check deferred: %s", exc)

    if token_is_blocked:
        st.error(
            f"⛔ **Token Consumption Turned OFF**: {block_reason}  \n"
            "Further questions are disabled. Disengage the Emergency Kill-Switch or reset token "
            "usage in the sidebar to re-enable chat."
        )

    # Clear button right above question textbox
    _, col_clear = st.columns([5, 1])
    with col_clear:
        if st.button(
            "🗑️ Clear",
            key="clear_chat_above_input",
            help="Reset and clear consultation conversation",
            width="stretch"
        ):
            st.session_state.messages = []
            try:
                run_async(
                    DatabaseManager.save_workflow_checkpoint(
                        thread_id=thread_id,
                        checkpoint_id="latest",
                        checkpoint_payload={"messages": []},
                        metadata={"caller_id": caller_key, "action": "cleared"},
                        checkpoint_ns="advisory_chat",
                    )
                )
            except Exception as exc:
                logger.warning("Could not clear persistent chat history in DB: %s", exc)
            st.rerun()

    # Chat input - dynamically disabled when kill-switch is active or quota exceeded
    chat_placeholder = (
        "⛔ Token consumption turned OFF — consultation disabled"
        if token_is_blocked
        else "Ask about life purpose, biblical wisdom, discipleship, or theological topics..."
    )
    if prompt_input := st.chat_input(chat_placeholder, disabled=token_is_blocked):
        if token_is_blocked:
            st.error(f"⛔ Token consumption turned OFF: {block_reason}")
            st.stop()

        from agent.quality_control import PromptInjectionSanitizer

        injection_hits = PromptInjectionSanitizer.detect(prompt_input)
        if injection_hits:
            logger.warning(
                "Blocked chat input matching prompt-injection rule(s): %s",
                "; ".join(injection_hits),
            )
            st.error(
                "⛔ Your message was blocked because it contains restricted "
                "instruction or delimiter patterns."
            )
            st.stop()

        prompt_input = PromptInjectionSanitizer.neutralize_exfiltration_markdown(
            PromptInjectionSanitizer.strip_invisible_chars(prompt_input)
        ).strip()
        if not prompt_input:
            st.error("⛔ Question must not be empty.")
            st.stop()

        ast_violations = _screen_chat_prompt(prompt_input)
        if ast_violations:
            msg = "⛔ Forbidden dynamic execution term in question: " + "; ".join(
                ast_violations
            )
            st.error(msg)
            st.stop()

        from app.services.governance_guard import evaluate_rag_response

        _pre_governance = evaluate_rag_response(
            prompt=prompt_input,
            draft_answer="",
            authorized_chunks=[],
            check_groundedness=False,
        )
        if _pre_governance.blocked:
            st.error(f"? {_pre_governance.blocked_message}")
            st.stop()

        try:
            from quality_gate.governance import GovernancePipeline
        except ModuleNotFoundError:
            GovernancePipeline = None

        if GovernancePipeline is not None:
            _qg_ctx = st.session_state.get("quality_gate_context", "default")
            _gov_res = GovernancePipeline().evaluate_output(
                prompt_input,
                context=None if _qg_ctx == "default" else _qg_ctx,
            )
            if not _gov_res.allowed:
                st.error(f"⛔ {_gov_res.blocked_message}")
                st.stop()

        t_start_chat = time.perf_counter()
        st.session_state.messages.append({"role": "user", "content": prompt_input})
        with st.chat_message("user"):
            st.markdown(prompt_input)

        # Snapshot messages and caller identity on the main Streamlit thread before launching worker
        # thread
        current_messages_snapshot = list(st.session_state.get("messages", []))
        caller_id_curr = st.session_state.get(
            "user_email"
        ) or st.session_state.get("user_sub") or "anonymous"

        with st.chat_message("assistant"):
            with st.status("Querying knowledge base...", expanded=True) as status:
                from agent.guardrails import GroundingGuardrail

                selected_audience = st.session_state.get("quality_gate_context", "default")
                system_prompt = GroundingGuardrail.build_system_prompt(
                    audience_type=selected_audience
                )
                print(
                    f"Instruction prompt (audience={selected_audience}):\n{system_prompt}",
                    flush=True
                )
                async def perform_search():
                    caller_id = caller_id_curr
                    est_tokens = max(len(prompt_input.split()), (len(prompt_input) + 3) // 4)
                    try:
                        allowed, cur_tok, max_tok, enforce, err_reason = (
                            await DatabaseManager.check_token_limit(caller_id, est_tokens)
                        )
                        if not allowed:
                            return {
                                "blocked": True,
                                "reason": err_reason or (
                                    f"Managed token limit exceeded ({cur_tok}/{max_tok}). Token "
                                    "consumption turned off."
                                ),
                            }
                    except Exception as exc:
                        logger.warning("Token limit check error in perform_search: %s", exc)
                        return {
                            "blocked": True,
                            "reason": (
                                f"Token verification error: {exc}. Token consumption turned off "
                                "for security."
                            ),
                        }

                    # Incorporate prior conversational context for multi-turn inquiry awareness
                    # (from thread-safe snapshot)
                    prior_msgs = [m for m in current_messages_snapshot[:-1] if m.get("content")]
                    search_query = prompt_input
                    if prior_msgs:
                        # Up to last 3 user/assistant conversational turns
                        last_few = prior_msgs[-6:]
                        conv_history_text = "\n".join(
                            f"{'User' if m['role'] == 'user' else 'Advisor'}: {m['content']}"
                            for m in last_few
                        )
                        # If user asks a follow-up ("tell me more", "how about that second point?"),
                        # augment search query with recent user queries
                        prior_user_queries = [m["content"] for m in last_few if m["role"] == "user"]
                        if prior_user_queries:
                            search_query = f"{' '.join(prior_user_queries[-2:])} {prompt_input}"
                    else:
                        conv_history_text = "None (first turn)"

                    backend = os.getenv("RETRIEVAL_BACKEND", "").lower()
                    emb = await generate_embedding(search_query)

                    # Shared team memory recall (opt-in): enrich the answer with
                    # cross-agent facts and prior shared chat visible to the
                    # caller's roles. Fail-open to no memory on any error.
                    shared_memory_block = ""
                    if st.session_state.get("shared_memory_enabled", False):
                        try:
                            recall = await SharedMemoryStore.recall(
                                query=search_query,
                                user_roles=list(roles),
                                top_k=4,
                                scope="all",
                            )
                            mem_lines = []
                            for m in recall.get("memories", []):
                                mem_lines.append(
                                    f"- [Fact/{m.get('source', 'agent')}] {m.get('value', '')}"
                                )
                            for c in recall.get("chat_messages", []):
                                mem_lines.append(
                                    f"- [Chat/{c.get('role', 'user')}] {c.get('content', '')}"
                                )
                            if mem_lines:
                                shared_memory_block = (
                                    "\n\nShared Team Memory (recalled from the shared pgvector "
                                    "memory store, "
                                    "visible to your roles):\n" + "\n".join(mem_lines[:8])
                                )
                        except Exception as exc:
                            logger.warning("Shared memory recall deferred: %s", exc)

                    if backend == "azure":
                        from app.db.azure_search import azure_hybrid_search
                        rows = await azure_hybrid_search(search_query, emb, roles, limit=5)
                    elif backend in ("gcp", "google_cloud", "vertex"):
                        from app.db.gcp_search import gcp_hybrid_search
                        rows = await gcp_hybrid_search(search_query, emb, roles, limit=5)
                    elif backend in ("databricks", "databrick"):
                        from app.db.databricks_search import databricks_hybrid_search
                        rows = await databricks_hybrid_search(search_query, emb, roles, limit=5)
                    else:
                        await DatabaseManager.get_pool()
                        rows = await DatabaseManager.hybrid_search(
                            search_query,
                            emb,
                            roles,
                            limit=5
                        )
                        if not rows:
                            rows = await DatabaseManager.secure_search(emb, roles, limit=5)

                    if not rows:
                        logger.debug(
                            "RAG UI debug: no rows returned for query=%r roles=%s backend=%s",
                            prompt_input, roles, backend,
                        )
                        return None
                    logger.debug(
                        "RAG UI debug: rows returned=%d for query=%r roles=%s backend=%s",
                        len(rows), prompt_input, roles, backend,
                    )
                    context = "\n\n".join(
                        f"[Doc: {r['title']}, Chunk {r.get('chunk_index', 0)}]:\n{r['content']}"
                        for r in rows
                    )
                    # Persona + audience guidance travel on the dedicated system-role
                    # channel (see app/db/llm.py::_build_messages) instead of being
                    # prepended to this blob, where thousands of tokens of retrieved
                    # documents would dilute the tone instructions. A short tail-anchored
                    # reminder near the question reinforces the selected advisor voice.
                    advisor_role = _get_ui_copy(selected_audience)["advisor_role"]
                    tail_note = (
                        f"\nRespond now as the {advisor_role}: speak directly and personally "
                        "to the person asking, with genuine warmth and care."
                    )
                    # Faith contexts get a deterministic scripture guarantee: scan the
                    # retrieved chunks for labelled Bible references, rank them against
                    # the question, and direct the model to quote the winner verbatim.
                    # Fail-open to the soft audience-prompt rule on any error or miss.
                    scripture_block = ""
                    if (selected_audience or "").strip().lower() == "christian":
                        try:
                            from app.rag.scripture import build_scripture_directive

                            scripture_block = build_scripture_directive(rows, prompt_input)
                        except Exception as exc:
                            logger.warning("Scripture directive skipped: %s", exc)
                    prompt = (
                        f"Recent Conversation History:\n{conv_history_text}\n\n"
                        f"Authorized Context:\n{context}{shared_memory_block}\n\n"
                        f"{scripture_block}"
                        f"Current Question: {prompt_input}\n{tail_note}\nAnswer:"
                    )
                    return {
                        "prompt": prompt,
                        "system_prompt": system_prompt,
                        "rows": rows,
                        "avg_conf": sum(float(r["similarity"]) for r in rows) / len(rows),
                    }


                result = run_async(perform_search())
                roles_repr = json.dumps(roles)
                backend_current = os.getenv("RETRIEVAL_BACKEND", "pgvector").lower()
                if backend_current == "azure":
                    sql_query = (
                        "-- Azure AI Search Query (VectorizedQuery + OData RBAC Filter + Semantic "
                        "Re-ranker)\n"
                        f"-- Endpoint: {os.getenv('AZURE_SEARCH_ENDPOINT', 'https://<azure-search-instance>.search.windows.net')}\n"
                        "-- Index: "
                        f"{os.getenv('AZURE_SEARCH_INDEX_NAME', 'enterprise-documents-index')}\n"
                        f"-- Search Text: {json.dumps(prompt_input)}\n"
                        f"-- OData RBAC Filter: allowed_roles/any(r: " + " or ".join(
                            [f"r eq '{role}'" for role in roles]
                        ) + ")\n"
                        "-- Query Type: semantic (Bing Semantic Ranker 'semantic-config')\n"
                        "-- Top-K: 3"
                    )
                elif backend_current in ("gcp", "google_cloud", "vertex"):
                    sql_query = (
                        "-- Google Cloud Vertex AI Vector Search (findNeighbors + Restricts RBAC "
                        "Filter)\n"
                        "-- Project: "
                        f"{os.getenv('GCP_PROJECT_ID', os.getenv('PROJECT_ID', 'gcp-project'))}\n"
                        f"-- Index Endpoint: {os.getenv('GCP_INDEX_ENDPOINT_ID', 'endpoint-id')}\n"
                        "-- Deployed Index: "
                        f"{os.getenv('GCP_DEPLOYED_INDEX_ID', 'enterprise_rag_index')}\n"
                        f"-- Restricts: namespace='allowed_roles', allowList={roles_repr}\n"
                        "-- Algorithm: ScaNN / Tree-AH HNSW cosine similarity\n"
                        "-- Neighbor Count: 3"
                    )
                elif backend_current in ("databricks", "databrick"):
                    dbx_index = os.getenv(
                        "DATABRICKS_INDEX_NAME",
                        "main.enterprise_rag.document_chunks_index",
                    )
                    sql_query = (
                        "-- Databricks Mosaic AI Vector Search Query (Direct Vector Access + Unity "
                        "Catalog RBAC)\n"
                        "-- Host: "
                        f"{os.getenv('DATABRICKS_HOST', 'dbc-xxxx.cloud.databricks.com')}\n"
                        f"-- Index: {dbx_index}\n"
                        f"-- Filters JSON: " + json.dumps({"allowed_roles": roles}) + "\n"
                        "-- Top-K: 3"
                    )
                else:
                    sql_query = (
                        "-- 1. Dense Vector Retrieval (HNSW Cosine Similarity)\n"
                        "SELECT c.id, d.document_id, d.title, c.chunk_index, c.content,\n"
                        "       1 - (c.embedding <=> $1::vector) AS similarity\n"
                        "FROM document_chunks c\n"
                        "JOIN documents d ON c.document_id = d.id\n"
                        "WHERE d.allowed_roles ?| $2::text[]\n"
                        "ORDER BY c.embedding <=> $1::vector LIMIT 6;\n\n"
                        "-- 2. Sparse Full-Text Retrieval (GIN tsvector / ts_rank)\n"
                        "SELECT c.id, d.document_id, d.title, c.chunk_index, c.content,\n"
                        "       ts_rank(c.tsv, plainto_tsquery('english', $3)) AS text_rank\n"
                        "FROM document_chunks c\n"
                        "JOIN documents d ON c.document_id = d.id\n"
                        "WHERE d.allowed_roles ?| $2::text[]\n"
                        "  AND c.tsv @@ plainto_tsquery('english', $3)\n"
                        "ORDER BY text_rank DESC LIMIT 6;\n\n"
                        "-- 3. Reciprocal Rank Fusion: RRF_Score = sum( 1 / (60 + rank) )\n"
                        f"-- Parameter bindings: $1=<1536-dim vector>, $2={roles_repr}, "
                        f"$3={json.dumps(prompt_input)}"
                    )
                if result and result.get("blocked"):
                    status.update(
                        label="Token Quota Exceeded / Turn-Off Active",
                        state="error",
                        expanded=False
                    )
                    response_text = (
                        "⛔ **Token Consumption Turned Off**: "
                        f"{result.get('reason', 'Managed limit reached.')}"
                    )
                    st.error(response_text)
                    citations = []
                    sql_query = (
                        "-- Query execution blocked: token consumption turned off by emergency "
                        "kill-switch or managed budget limit."
                    )
                    logger.debug(
                        "RAG UI debug: token blocked for query=%r caller=%s reason=%s",
                        prompt_input, caller_id_curr, result.get('reason', 'unknown'),
                    )
                elif not result:
                    status.update(label="Access Denied / Not Found", state="error", expanded=False)
                    response_text = (
                        "⚠️ No authorized documentation found matching your security credentials. "
                        f"The roles `{roles}` are not authorized to access matching documents."
                    )
                    st.markdown(response_text)
                    citations = []
                    logger.debug(
                        "RAG UI debug: result=None (no rows) for query=%r roles=%s",
                        prompt_input, roles,
                    )
                else:
                    status.update(label="Response Streaming", state="complete", expanded=False)
                    # Conversational path uses a modestly warm sampling temperature to
                    # avoid formulaic phrasing; SDLC/code-generation callers keep the
                    # deterministic 0.0 default in app/db/llm.py. Tokens render into a
                    # placeholder slot so the polished answer can replace them once
                    # streaming ends (no raw [Doc: ...] markers persist in the bubble).
                    answer_slot = st.empty()
                    if is_chat_backend_ready():
                        raw_streamed = _stream_into_slot(
                            answer_slot,
                            chat_completion_stream_sync(
                                result["prompt"],
                                temperature=0.5,
                                system_prompt=result.get("system_prompt"),
                            ),
                        )
                    else:
                        # Backend unconfigured: the LLM layer would otherwise stream
                        # "[Local Mock Response for]: <prompt fragment>..." placeholder
                        # gibberish — suppress it instead of passing it off as an answer.
                        raw_streamed = ""
                        answer_slot.error(
                            "⚠️ **LLM backend unavailable** — no chat model/API key resolved. "
                            "Check `.env` (`OPENAI_API_KEY` / `AZURE_OPENAI_*` / `LLM_CHAT_MODEL`) "
                            "and restart the app. Mock placeholder output was suppressed."
                        )
                        logger.debug(
                            "RAG UI debug: LLM backend not ready for query=%r roles=%s",
                            prompt_input, roles,
                        )
                    response_text = raw_streamed
                    citations = result["rows"]
                    if not raw_streamed:
                        logger.debug(
                            "RAG UI debug: empty raw_streamed answer for query=%r roles=%s",
                            prompt_input, roles,
                        )
                    if not st.session_state.get("_rag_modules_refreshed"):
                        _refresh_rag_modules()
                        st.session_state["_rag_modules_refreshed"] = True
                    from agent.quality_control import SecretScanner
                    from app.rag.answer_improver import apply_answer_improvement
                    from app.services.governance_guard import (
                        enforce_citation_policy,
                        enforce_rag_grounding_gate,
                    )

                    response_text, _ui_triad, _ui_gate_blocked = (
                        enforce_rag_grounding_gate(
                            question=prompt_input,
                            answer=response_text,
                            context_chunks=citations,
                        )
                    )
                    logger.debug(
                        "RAG UI debug: enforce_grounding_gate #1 gate_blocked=%s "
                        "triad=%s composite=%.3f context_rel=%.3f faith=%.3f ans_rel=%.3f "
                        "diagnostics=%s",
                        _ui_gate_blocked, _ui_triad.status, _ui_triad.composite_score,
                        _ui_triad.context_relevance, _ui_triad.faithfulness,
                        _ui_triad.answer_relevance, _ui_triad.diagnostics,
                    )
                    if _ui_gate_blocked or _ui_triad.status != "PASS":
                        print(
                            f"RAG UI GUARDRAIL enforce_grounding_gate #1 "
                            f"gate_blocked={_ui_gate_blocked} status={_ui_triad.status} "
                            f"composite={_ui_triad.composite_score:.3f} "
                            f"context_rel={_ui_triad.context_relevance:.3f} "
                            f"faith={_ui_triad.faithfulness:.3f} "
                            f"ans_rel={_ui_triad.answer_relevance:.3f} "
                            f"diagnostics={_ui_triad.diagnostics}",
                            flush=True,
                        )
                    _was_gate_blocked = _ui_gate_blocked
                    response_text, _ui_gate_blocked = enforce_citation_policy(
                        response_text,
                        citations,
                        _ui_gate_blocked,
                        prompt=prompt_input,
                    )
                    if _ui_gate_blocked and not _was_gate_blocked:
                        print(
                            "RAG UI GUARDRAIL enforce_citation_policy "
                            f"blocked=True chunks={len(citations)}",
                            flush=True,
                        )

                    def _sanitize_ui_regen(text: str) -> str:
                        return PromptInjectionSanitizer.neutralize_exfiltration_markdown(
                            PromptInjectionSanitizer.strip_invisible_chars(
                                SecretScanner.redact_secrets(text)
                            )
                        )

                    response_text = run_async(
                        apply_answer_improvement(
                            response_text,
                            citations,
                            prompt_input,
                            chat_completion,
                            gate_blocked=_ui_gate_blocked,
                            threshold=0.90,
                            sanitize_fn=_sanitize_ui_regen,
                        )
                    )
                    _draft_before_gov = response_text
                    _output_governance = evaluate_rag_response(
                        prompt=prompt_input,
                        draft_answer=response_text,
                        authorized_chunks=[
                            str(r.get("content", "")) for r in citations
                        ],
                        domain=os.getenv("GOVERNANCE_DOMAIN") or None,
                        check_groundedness=False,
                    )
                    logger.debug(
                        "RAG UI debug: evaluate_rag_response allowed=%s blocked=%s "
                        "grounded=%s chunks=%d draft_preview=%r",
                        _output_governance.allowed,
                        _output_governance.blocked,
                        _output_governance.grounded,
                        len(citations),
                        (_draft_before_gov or "")[:160],
                    )
                    if _output_governance.blocked or not _output_governance.grounded:
                        print(
                            "RAG UI GUARDRAIL evaluate_rag_response "
                            f"allowed={_output_governance.allowed} "
                            f"blocked={_output_governance.blocked} "
                            f"grounded={_output_governance.grounded} "
                            f"chunks={len(citations)}",
                            flush=True,
                        )
                    if _output_governance.blocked:
                        response_text = (
                            _output_governance.blocked_message
                            or "Response blocked by the active governance policy."
                        )
                    else:
                        response_text = _output_governance.sanitized_text
                    # Conversational view: hide inline source annotations so the prose
                    # reads naturally. `response_text` keeps its [Doc:] markers and is
                    # passed unchanged to the grounding gate below, which parses them.
                    answer_slot.markdown(_clean_for_display(response_text))
                    try:
                        # Account for the full instruction surface: the user-turn blob
                        # plus the system-role persona payload sent alongside it.
                        _system_payload = result.get("system_prompt") or ""
                        _full_instruction = f"{result['prompt']}\n\n{_system_payload}"
                        p_tokens = max(
                            len(_full_instruction.split()),
                            (len(_full_instruction) + 3) // 4
                        )
                        c_tokens = max(len(response_text.split()), (len(response_text) + 3) // 4)
                        caller_key_curr = st.session_state.get(
                            "user_email"
                        ) or st.session_state.get("user_sub") or "anonymous"
                        rec = run_async(DatabaseManager.record_token_consumption(
                            caller_id=caller_key_curr,
                            prompt_tokens=p_tokens,
                            completion_tokens=c_tokens,
                            model=get_active_chat_model(),
                            operation_type="streamlit_chat",
                            metadata={"roles": roles, "citations": len(citations)},
                        ))
                        if rec and "cumulative_tokens" in rec:
                            st.session_state["token_usage_cached"] = rec["cumulative_tokens"]
                    except Exception as exc:
                        logger.error("Streamlit token ledger record error: %s", exc)

                chat_duration_ms = round((time.perf_counter() - t_start_chat) * 1000, 2)
                try:
                    import hashlib

                    from app.services.governance_guard import enforce_rag_grounding_gate

                    _eval_answer, triad_score, gate_blocked = enforce_rag_grounding_gate(
                        question=prompt_input,
                        answer=response_text,
                        context_chunks=citations,
                    )
                    logger.debug(
                        "RAG UI debug: enforce_grounding_gate #2 gate_blocked=%s "
                        "triad=%s composite=%.3f context_rel=%.3f faith=%.3f ans_rel=%.3f "
                        "diagnostics=%s",
                        gate_blocked, triad_score.status, triad_score.composite_score,
                        triad_score.context_relevance, triad_score.faithfulness,
                        triad_score.answer_relevance, triad_score.diagnostics,
                    )
                    if gate_blocked or triad_score.status != "PASS":
                        print(
                            f"RAG UI GUARDRAIL enforce_grounding_gate #2 "
                            f"gate_blocked={gate_blocked} status={triad_score.status} "
                            f"composite={triad_score.composite_score:.3f} "
                            f"diagnostics={triad_score.diagnostics}",
                            flush=True,
                        )
                    tracer.record_rag_triad(
                        question=prompt_input,
                        answer=_eval_answer,
                        triad_score=triad_score,
                        roles=roles,
                        duration_ms=chat_duration_ms,
                        model=get_active_chat_model(),
                    )
                    run_async(DatabaseManager.record_evaluation_score(
                        caller_id=caller_id_curr,
                        roles=roles,
                        layer="ui",
                        model=get_active_chat_model(),
                        query_sha256=hashlib.sha256(prompt_input.encode("utf-8")).hexdigest(),
                        triad_score=triad_score,
                        gate_blocked=gate_blocked,
                        duration_ms=chat_duration_ms,
                    ))
                except Exception as exc:
                    logger.warning("Streamlit RAG evaluation score record error: %s", exc)
                tracer.record_chat_interaction(
                    question=prompt_input,
                    answer=response_text,
                    roles=roles,
                    duration_ms=chat_duration_ms,
                    model=get_active_chat_model(),
                )


            if citations:
                with st.expander("📚 Sources & Citations", expanded=False):
                    st.caption("RRF Score (combining vector similarity + full-text keyword rank)")
                    sorted_citations = sorted(
                        citations,
                        key=lambda r: float(r.get("rrf_score", r.get("similarity", 0.0))),
                        reverse=True,
                    )
                    for idx, row in enumerate(sorted_citations, start=1):
                        score_str = (
                            f"RRF Score: `{float(row['rrf_score']):.4f}`"
                            if "rrf_score" in row
                            else f"Similarity: `{float(row.get('similarity', 0.0)):.2f}`"
                        )
                        human_title = _format_human_title(row.get("title", ""))
                        st.markdown(f"- **[{idx}] {human_title}** ({score_str})")
                        st.caption(row["content"][:250] + "...")
        # Store clean conversational text for replay. Provenance lives in the
        # per-message citations (rendered in the Sources expander), not inline.
        st.session_state.messages.append({
            "role": "assistant",
            "content": _clean_for_display(response_text),
            "citations": citations,
            "sql": sql_query,
        })
        # Persist updated conversation to database so it survives page reloads
        try:
            run_async(
                asyncio.wait_for(
                    DatabaseManager.save_workflow_checkpoint(
                        thread_id=thread_id,
                        checkpoint_id="latest",
                        checkpoint_payload={"messages": st.session_state.messages},
                        metadata={
                            "caller_id": caller_key,
                            "messages_count": len(st.session_state.messages)
                        },
                        checkpoint_ns="advisory_chat",
                    ),
                    timeout=30.0,
                )
            )
        except Exception as exc:
            detail = (
                str(exc)
                or "database operation timed out after 30s (check DB connectivity or locks)"
            )
            logger.warning(
                "Could not persist conversation history: %s (%s)",
                type(exc).__name__,
                detail
            )
            st.warning(f"Could not persist conversation history: {type(exc).__name__}: {detail}")

        # Opt-in shared team memory: persist this exchange to a shared thread
        # visible to the caller's roles, so the team (and other agents) can
        # recall it later. Uses a stable shared thread ID per role-set.
        if st.session_state.get("shared_memory_enabled", False):
            try:
                shared_thread_key = f"team-advisory:{','.join(sorted(roles)) or 'engineer'}"
                shared_tid = st.session_state.get("shared_thread_id")

                async def _persist_shared_memory(tid: Optional[str]) -> Optional[str]:
                    if not tid:
                        existing = await SharedMemoryStore.list_threads(
                            user_roles=list(roles), limit=100
                        )
                        match = next(
                            (t for t in existing if t.get("title") == shared_thread_key),
                            None,
                        )
                        tid = match["thread_id"] if match else None
                    if not tid:
                        tid = await SharedMemoryStore.create_thread(
                            title=shared_thread_key,
                            allowed_roles=list(roles),
                            created_by=caller_key,
                        )
                    if tid:
                        await SharedMemoryStore.append_message(
                            thread_id=tid,
                            message=prompt_input,
                            role="user",
                            metadata={"caller_sub": caller_key, "citations": len(citations)},
                            user_roles=list(roles),
                        )
                        await SharedMemoryStore.append_message(
                            thread_id=tid,
                            message=response_text,
                            role="assistant",
                            metadata={"caller_sub": caller_key},
                            user_roles=list(roles),
                        )
                    return tid

                shared_tid = run_async(
                    asyncio.wait_for(_persist_shared_memory(shared_tid), timeout=30.0)
                )
                if shared_tid:
                    shared_tid_str = str(shared_tid)
                    st.session_state["shared_thread_id"] = shared_tid_str
                    st.session_state["shared_memory_status"] = (
                        "ok",
                        f"🧠 Saved to shared team memory (`{shared_tid_str[:8]}...`)"
                    )
                else:
                    st.session_state["shared_memory_status"] = (
                        "warn",
                        "Shared team memory: could not create or locate a shared thread (check "
                        "server logs for `create_thread` details).",
                    )
            except Exception as exc:
                detail = str(exc) or type(exc).__name__
                logger.warning("Could not persist to shared team memory: %s", detail)
                st.session_state["shared_memory_status"] = (
                    "warn",
                    f"Could not persist to shared team memory: {type(exc).__name__}: {detail}"
                )
        st.rerun()

    # Centered Page Footer placed cleanly at the bottom
    st.markdown(
        """
        <div style="text-align: center; color: #888888; font-size: 0.85rem;
                    padding-top: 1.5rem; padding-bottom: 2rem;">
            Architected by <b>Ken Wong</b> |
            <a href="https://linkedin.com/in/kenwong-architect" target="_blank"
               style="color: inherit; text-decoration: underline;">LinkedIn</a> |
            <a href="https://github.com/Kenono2000/enterprise-rag-pgvector-rbac" target="_blank"
               style="color: inherit; text-decoration: underline;">GitHub</a>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------


def main():
    st.set_page_config(
        page_title="Christian Knowledge Advisory RAG | Ken Wong",
        page_icon="🕊️",
        layout="centered",
        initial_sidebar_state="collapsed",
    )

    # 1. Handle the OAuth callback if ?code= is in URL params
    _handle_oauth_callback()

    # 2. Rehydrate session from secure browser cookie if unauthenticated (survives browser refresh)
    _restore_session_from_cookie()

    # 3. Evaluate SessionIdleManager invariants (inactivity timeout & max session lifetime)
    if not _check_session_lifecycle():
        return

    if not _is_authenticated():
        _render_sign_in_page()
    else:
        # Inject client-side DOM activity tracking & cookie syncer
        _render_session_tracker_component()
        _render_user_header()
        _render_rag_interface()


if __name__ == "__main__":
    main()
else:
    # Streamlit runs the module directly — call main() at module level
    main()
