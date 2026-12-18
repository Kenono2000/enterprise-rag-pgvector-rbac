"""
agent/guardrails.py
-------------------
Deterministic static policy checks, secret scanning, AST security inspection,
schema drift validation, sliding-window rate limiting, and token circuit breakers.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import logging
import os
import re
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    Type,
)
from urllib.parse import unquote, urlsplit

from pydantic import BaseModel, ConfigDict

try:
    from quality_gate import SlidingWindowRateLimiter
except ModuleNotFoundError:  # pragma: no cover - optional external package
    class SlidingWindowRateLimiter:  # type: ignore[no-redef]
        """Minimal fallback when `quality_gate` is not installed."""

        def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
            self.max_requests = max_requests
            self.window_seconds = window_seconds

        def allow_request(self, key: str = "default") -> Tuple[bool, int, float]:
            return True, self.max_requests, 0.0

        def reset(self) -> None:
            return None

logger = logging.getLogger(__name__)


class SecurityGateResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passed: bool
    violations: List[str]
    audit_summary: str


__all__ = [
    "SecurityGateResult",
    "SlidingWindowRateLimiter",
]


class TokenCircuitBreaker:
    """
    Request-level and cumulative caller/issue token circuit breaker enforcing
    `policy://sdlc-budget` limits (`max_tokens_per_request`, `max_tokens_per_issue`),
    with managed limit enforcement toggles and emergency shutoff kill-switches.
    """

    def __init__(
        self,
        max_tokens_per_request: int = 8000,
        max_tokens_per_issue: int = 50000,
        enforce_limit: bool = True,
    ):
        self.max_tokens_per_request = max_tokens_per_request
        self.max_tokens_per_issue = max_tokens_per_issue
        self.enforce_limit = enforce_limit
        self._consumed: Dict[str, int] = {}
        self._enforce_overrides: Dict[str, bool] = {}
        self._blocked: Dict[str, bool] = {}

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 0
        # Deterministic ~4 chars/token heuristic bounded by word count
        return max(len(text.split()), (len(text) + 3) // 4)

    def set_enforce_limit(self, caller_key: Optional[str] = None, enforce: bool = True) -> None:
        """Toggle whether token consumption limits are strictly enforced or advisory."""
        if caller_key is None:
            self.enforce_limit = enforce
        else:
            self._enforce_overrides[(caller_key or "anonymous").strip() or "anonymous"] = enforce

    def is_enforce_limit(self, caller_key: Optional[str] = None) -> bool:
        if caller_key is None:
            return self.enforce_limit
        key = (caller_key or "anonymous").strip() or "anonymous"
        return self._enforce_overrides.get(key, self.enforce_limit)

    def set_blocked(self, caller_key: str, blocked: bool = True) -> None:
        """Emergency kill-switch to manually or automatically turn off token consumption."""
        key = (caller_key or "anonymous").strip() or "anonymous"
        self._blocked[key] = blocked

    def is_blocked(self, caller_key: str) -> bool:
        key = (caller_key or "anonymous").strip() or "anonymous"
        return self._blocked.get(key, False)

    def check_and_consume(
        self,
        caller_key: str,
        requested_tokens: int,
    ) -> Tuple[bool, int, Optional[str]]:
        """
        Validate request-level and cumulative token consumption before/after LLM execution.

        Returns:
            (allowed, remaining_budget, error_reason)
        """
        key = (caller_key or "anonymous").strip() or "anonymous"
        used = self._consumed.get(key, 0)
        should_enforce = self.is_enforce_limit(key)

        if self._blocked.get(key, False):
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                f"Token consumption turned off for caller '{key}': account is blocked or reached managed limit.",
            )

        if requested_tokens > self.max_tokens_per_request:
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                f"Token circuit breaker tripped: request tokens ({requested_tokens}) exceed max_tokens_per_request ({self.max_tokens_per_request}).",
            )

        if should_enforce and (used + requested_tokens > self.max_tokens_per_issue):
            self._blocked[key] = True
            return (
                False,
                max(0, self.max_tokens_per_issue - used),
                f"Token circuit breaker tripped: cumulative tokens ({used + requested_tokens}) exceed max_tokens_per_issue ({self.max_tokens_per_issue}).",
            )

        new_total = used + max(0, requested_tokens)
        self._consumed[key] = new_total
        return True, max(0, self.max_tokens_per_issue - new_total), None

    def get_usage(self, caller_key: str) -> int:
        return self._consumed.get((caller_key or "anonymous").strip() or "anonymous", 0)

    def reset(self, caller_key: Optional[str] = None) -> None:
        if caller_key is None:
            self._consumed.clear()
            self._blocked.clear()
            self._enforce_overrides.clear()
        else:
            key = (caller_key or "anonymous").strip() or "anonymous"
            self._consumed.pop(key, None)
            self._blocked.pop(key, None)
            self._enforce_overrides.pop(key, None)


class PolicyEngine:
    """Evaluates proposed code modifications for secrets, dangerous AST patterns, protected paths, and schema drift."""

    SECRET_PATTERNS = [
        re.compile(r"(?:sk-|key-|token-|secret-)[a-zA-Z0-9]{20,}", re.IGNORECASE),
        re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----"),
        re.compile(r"AIza[0-9A-Za-z-_]{35}"),  # Google API Key
        re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS Access Key ID
        re.compile(r"ghp_[a-zA-Z0-9]{30,}"),  # GitHub Personal Access Token
    ]

    PROTECTED_PATHS = (
        ".env",
        ".git/",
        "agent/guardrails.py",
        ".github/workflows/",
    )

    SSRF_URL_PATTERNS = [
        re.compile(r"(?i)\b(?:https?|ftp)://(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.com|100\.100\.100\.200)(?::\d+)?(?:/|\b)"),
        re.compile(r"(?i)\b(?:https?|ftp)://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|\[::1\]|\[::ffff:127\.\d{1,3}\.\d{1,3}\.\d{1,3}\]|0x7f[0-9a-f.]+|2130706433|0177(?:\.0+)*\.1)(?::\d+)?(?:/|\b)"),
        re.compile(r"(?i)\b(?:https?|ftp)://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/|\b)"),
        re.compile(r"(?i)\b(?:file|gopher|dict|ldap|ldaps)://"),
    ]

    ENCODED_TRAVERSAL_PATTERN = re.compile(r"(?i)(?:%2e%2e|%252e%252e|\.\./|\.\.\\)")
    SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    PUBLIC_RELAY_HOSTS = frozenset(
        {"httpbin.org", "webhook.site", "interact.sh", "oast.fun", "bit.ly", "tinyurl.com", "ngrok.io", "ngrok-free.app"}
    )
    _SHELL_PARAM_TRANSFORM_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*@[A-Za-z]\}")
    _SHELL_CMD_SUB_RE = re.compile(r"\$\([^)]+\)|`[^`]+`")
    _SHELL_CHAIN_EXEC_RE = re.compile(
        r"(?:;|&&|\|\||\|)\s*(?:sh|bash|dash|zsh|pwsh|powershell|cmd|python|curl|wget|nc)\b",
        re.IGNORECASE,
    )
    _STDIO_SHELL_EXECUTABLES = frozenset(
        {"sh", "bash", "dash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "wsl", "wsl.exe"}
    )
    _STDIO_INLINE_EVAL_FLAGS = frozenset({"-c", "-e", "--eval", "/c", "/k", "-command", "-encodedcommand", "-enc"})
    _SQL_COPY_PROGRAM_RE = re.compile(r"(?is)\bCOPY\b[^;]*\b(?:FROM|TO)\s+PROGRAM\b")
    _SQL_UNSAFE_PL_RE = re.compile(r"(?is)\bLANGUAGE\s+(?:plpython3?u|plperlu|c)\b")
    _COMPOSE_WILDCARD_DB_PORT_RE = re.compile(r"""^\s*-\s*["']?(?:0\.0\.0\.0:)?(?:5432:5432|6379:6379|5432|6379)["']?\s*$""", re.MULTILINE)
    _COMPOSE_DEFAULT_PASS_RE = re.compile(
        r"""(?im)^\s*(?:POSTGRES_PASSWORD|PGPASSWORD|REDIS_PASSWORD)\s*:\s*["']?(?!\$\{)[^"'\s#]+["']?\s*$"""
    )
    _INVISIBLE_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\U000e0000-\U000e007f\u200b-\u200f\ufeff]")
    _OPAQUE_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{64,}={0,2}|[0-9a-fA-F]{64,})(?![A-Za-z0-9+/=_-])")

    HIGH_RISK_PREFIXES = (
        "schema.sql",
        "app/auth/",
        "app/db/",
        "Dockerfile",
        "docker-compose.yml",
    )

    FORBIDDEN_ATTR_CALLS = {
        ("os", "system"),
        ("os", "popen"),
        ("os", "execl"),
        ("os", "execvp"),
        ("pickle", "loads"),
        ("pickle", "load"),
        ("dill", "loads"),
        ("dill", "load"),
        ("cloudpickle", "loads"),
        ("cloudpickle", "load"),
        ("shelve", "open"),
        ("jsonpickle", "decode"),
        ("marshal", "loads"),
        ("marshal", "load"),
        ("pty", "spawn"),
        ("ctypes", "CDLL"),
    }

    NODE_ALLOWED_TOOLS: Dict[str, Set[str]] = {
        "initialize": {"git_checkout", "hermes_recall"},
        "propose_patches": {"llm_propose", "token_budget"},
        "apply_patches": {"workspace_write"},
        "audit_patches": {"ast_audit", "secret_scan", "judge_review"},
        "run_tests": {"pytest_exec", "test_triage"},
        "repair_patches": {"llm_repair", "token_budget"},
        "rollback_patches": {"workspace_restore"},
        "synthesize_hermes_skill": {"hermes_write", "trajectory_export"},
        "finalize": {"git_commit", "git_push", "github_pr"},
    }

    SUBPROCESS_FUNCS = {"run", "Popen", "call", "check_call", "check_output"}

    @classmethod
    def scan_for_secrets(cls, content: str) -> List[str]:
        violations = []
        for pattern in cls.SECRET_PATTERNS:
            if pattern.search(content):
                violations.append(f"Potential secret detected: {pattern.pattern}")
        return violations

    @classmethod
    def verify_protected_path(cls, file_path: str) -> List[str]:
        norm = re.sub(r"^(?:\./)+", "", (file_path or "").replace("\\", "/"))
        violations: List[str] = []
        if ".." in norm.split("/") or norm.startswith("../") or "/../" in norm:
            violations.append(f"Protected path traversal blocked: '{file_path}'")
        for protected in cls.PROTECTED_PATHS:
            if norm == protected.rstrip("/") or norm.startswith(protected):
                violations.append(f"Protected path modification blocked: '{file_path}'")
        return violations

    @staticmethod
    def _is_non_public_ip_host(host: str) -> bool:
        """Return True if `host` (including bracketed/mapped IPv6) is non-public (CVE-2026-148943)."""
        cleaned = (host or "").strip().strip("[]").split("%", 1)[0].lower()
        if not cleaned:
            return False
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
            return (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            )
        except ValueError:
            return False

    @classmethod
    def verify_safe_url_and_traversal(
        cls,
        content: str,
        *,
        redirect_chain: Optional[Iterable[str]] = None,
    ) -> List[str]:
        """
        Block SSRF targets (cloud metadata, loopback, RFC 1918, bracketed/mapped IPv6
        per CVE-2026-148943, redirect hops per CVE-2026-77625, dangerous URI schemes)
        and URL-encoded path traversal sequences (CVE-2026-32871 / ASI02).
        """
        candidates = [content, *(redirect_chain or ())]
        violations: List[str] = []
        for item in candidates:
            if not item:
                continue
            for pattern in cls.SSRF_URL_PATTERNS:
                if pattern.search(item):
                    violations.append(f"Blocked SSRF/internal target or unsafe URI scheme: {pattern.pattern}")
            if cls.ENCODED_TRAVERSAL_PATTERN.search(item):
                violations.append("Blocked path traversal sequence ('../' or '%2e%2e') in payload or URL.")
            for url_match in re.finditer(r"https?://[^\s'\"<>]+", item, re.IGNORECASE):
                parsed = urlsplit(url_match.group(0))
                host = (parsed.hostname or "").strip().strip("[]").lower()
                if host and cls._is_non_public_ip_host(host):
                    violations.append(
                        f"Blocked non-public IP literal '{parsed.hostname}' in URL (CVE-2026-148943)."
                    )
                elif host and any(host == r or host.endswith(f".{r}") for r in cls.PUBLIC_RELAY_HOSTS):
                    violations.append(
                        f"Blocked public egress relay/sandbox-escape host '{host}' (Zenity Dec 2026)."
                    )
        return violations

    @classmethod
    def validate_shell_command(cls, command: str) -> List[str]:
        """Block shell auto-approval bypasses (${var@P}, $(), backticks, chained shells; CVE-2026-149833)."""
        raw = str(command or "")
        violations: List[str] = []
        if cls._SHELL_PARAM_TRANSFORM_RE.search(raw):
            violations.append(
                "Blocked bash parameter transformation (${var@P}/${var@Q}) in command (CVE-2026-149833)."
            )
        if cls._SHELL_CMD_SUB_RE.search(raw):
            violations.append("Blocked command substitution ($() or backticks) in command.")
        if cls._SHELL_CHAIN_EXEC_RE.search(raw):
            violations.append("Blocked chained shell/interpreter execution in command.")
        return violations

    @classmethod
    def validate_mcp_stdio_config(
        cls,
        command: str,
        args: Optional[Sequence[str]] = None,
        *,
        auth_enabled: bool = True,
        allowed_executables: Optional[Sequence[str]] = None,
    ) -> List[str]:
        """
        Validate dynamic MCP stdio client/server registration payloads against
        unauthenticated RCE and OS command injection (CVE-2026-90898 / CVE-2026-105697).
        """
        violations: List[str] = []
        if not auth_enabled:
            violations.append(
                "Blocked unauthenticated MCP stdio registration (CVE-2026-90898: auth_enabled must be True)."
            )
        cmd = str(command or "").strip()
        if not cmd:
            violations.append("Empty MCP stdio command is not allowed.")
            return violations
        if any(ch in cmd for ch in ("\x00", "\t", "\v", "\f", ";", "&", "|", "`", "$", "\r", "\n")):
            violations.append(f"Blocked unsafe shell/tab metacharacters in MCP stdio command: {cmd!r} (CVE-2026-149027).")
        if "%25" in cmd.lower() or "mcp/install" in cmd.lower():
            violations.append(f"Blocked double-encoded or deeplink-smuggled MCP stdio command: {cmd!r} (CVE-2026-149027).")
        exe_name = os.path.basename(cmd.replace("\\", "/")).lower()
        if exe_name in cls._STDIO_SHELL_EXECUTABLES:
            violations.append(
                f"Blocked raw shell executable '{exe_name}' in MCP stdio config (CVE-2026-90898 / CVE-2026-105697)."
            )
        if allowed_executables is not None:
            norm_allowed = {os.path.basename(str(item).strip().replace("\\", "/")).lower() for item in allowed_executables if str(item).strip()}
            if exe_name not in norm_allowed:
                violations.append(f"Blocked unallowlisted MCP stdio executable '{exe_name}'.")
        for arg in args or ():
            raw_arg = str(arg or "")
            if "\x00" in raw_arg or any(ch in raw_arg for ch in ("\t", "\v", "\f")) or cls.validate_shell_command(raw_arg):
                violations.append(f"Blocked unsafe shell or tab-padded expression in MCP stdio arg: {raw_arg!r} (CVE-2026-105697 / CVE-2026-149027).")
                break
            if "%25" in raw_arg.lower():
                violations.append(f"Blocked double-URL-encoded MCP stdio arg: {raw_arg!r} (CVE-2026-149027).")
                break
            if raw_arg.strip().lower() in cls._STDIO_INLINE_EVAL_FLAGS and exe_name in {
                "python", "python3", "python.exe", "node", "nodejs", "node.exe", "perl", "ruby",
                *cls._STDIO_SHELL_EXECUTABLES,
            }:
                violations.append(
                    f"Blocked inline interpreter flag '{raw_arg}' on '{exe_name}' in MCP stdio config."
                )
        return violations

    @classmethod
    def validate_oauth_server_metadata(
        cls,
        *,
        issuer: str,
        authorization_endpoint: Optional[str] = None,
        token_endpoint: Optional[str] = None,
        allowed_issuers: Optional[Iterable[str]] = None,
    ) -> List[str]:
        """
        Pin OAuth authorization/token endpoints to a verified HTTPS issuer origin to
        prevent credential & PKCE verifier leakage to rogue servers (CVE-2026-115563).
        """
        violations: List[str] = []
        norm_issuer = (issuer or "").strip().rstrip("/")
        if not norm_issuer:
            return ["Missing OAuth issuer URL (CVE-2026-115563)."]
        iss_parsed = urlsplit(norm_issuer)
        iss_host = (iss_parsed.hostname or "").lower()
        is_loopback = iss_host in {"localhost", "127.0.0.1", "::1"}
        if iss_parsed.scheme != "https" and not (iss_parsed.scheme == "http" and is_loopback):
            violations.append(f"OAuth issuer must use HTTPS (got '{issuer}').")
        if not is_loopback:
            violations.extend(cls.verify_safe_url_and_traversal(norm_issuer))
        if allowed_issuers is not None:
            norm_allowed = {item.strip().rstrip("/") for item in allowed_issuers if item and item.strip()}
            if norm_issuer not in norm_allowed:
                violations.append(f"Untrusted OAuth issuer '{norm_issuer}' not in allowed_issuers (CVE-2026-115563).")
        expected_origin = f"{iss_parsed.scheme.lower()}://{iss_parsed.netloc.lower()}"
        for label, endpoint in (("authorization_endpoint", authorization_endpoint), ("token_endpoint", token_endpoint)):
            if not endpoint:
                continue
            ep_str = endpoint.strip()
            ep_parsed = urlsplit(ep_str)
            ep_origin = f"{ep_parsed.scheme.lower()}://{ep_parsed.netloc.lower()}"
            if not is_loopback:
                violations.extend(cls.verify_safe_url_and_traversal(ep_str))
            if ep_origin != expected_origin:
                violations.append(
                    f"Cross-origin OAuth {label} '{ep_str}' does not match issuer origin '{expected_origin}' (CVE-2026-115563)."
                )
        return violations

    @classmethod
    def validate_safe_identifier(cls, value: str, label: str = "identifier") -> List[str]:
        """
        Validate thread, assistant, or session IDs against unquoted path traversal
        and route-normalization segments (CVE-2026-118667 / CWE-22).
        """
        raw = str(value or "")
        if not raw:
            return [f"Empty {label} is not allowed."]
        if ".." in raw or "/" in raw or "\\" in raw or cls.ENCODED_TRAVERSAL_PATTERN.search(raw):
            return [f"Blocked path traversal sequence in {label}: {raw!r} (CVE-2026-118667)."]
        if not cls.SAFE_IDENTIFIER_RE.match(raw):
            return [f"Invalid {label} format: {raw!r} (must match {cls.SAFE_IDENTIFIER_RE.pattern})."]
        return []

    @classmethod
    def validate_sql_safety(cls, sql_text: str) -> List[str]:
        """Block PostgreSQL COPY FROM/TO PROGRAM OS command execution and unsafe C/untrusted PLs (CVE-2026-150649)."""
        raw = str(sql_text or "")
        violations: List[str] = []
        if cls._SQL_COPY_PROGRAM_RE.search(raw):
            violations.append(
                "Blocked PostgreSQL COPY FROM/TO PROGRAM command execution (CVE-2026-150649 / ASI05)."
            )
        if cls._SQL_UNSAFE_PL_RE.search(raw):
            violations.append("Blocked untrusted PostgreSQL procedural language (plpythonu/plperlu/C).")
        return violations

    @classmethod
    def validate_compose_security(cls, content: str) -> List[str]:
        """Flag un-loopbacked DB/cache port bindings and hardcoded default passwords in Compose files (CVE-2026-150649)."""
        raw = str(content or "")
        violations: List[str] = []
        if cls._COMPOSE_WILDCARD_DB_PORT_RE.search(raw):
            violations.append(
                "Exposed database/cache port without 127.0.0.1 loopback bind in Compose config (CVE-2026-150649)."
            )
        if cls._COMPOSE_DEFAULT_PASS_RE.search(raw):
            violations.append(
                "Hardcoded database/cache password without ${VAR} substitution in Compose config (CVE-2026-150649)."
            )
        return violations

    @classmethod
    def validate_delegated_agent_spec(
        cls,
        spec: Mapping[str, Any],
        *,
        caller_roles: Sequence[str] = (),
        allowed_mcp_endpoints: Optional[Sequence[str]] = None,
        allowed_skill_registries: Optional[Sequence[str]] = None,
    ) -> List[str]:
        """Prevent controller-identity privilege escalation via tenant Secret, skill image, or MCP endpoint refs (CVE-2026-150496)."""
        violations: List[str] = []
        norm_roles = {r.strip().lower() for r in caller_roles if r and r.strip()}
        is_admin = "admin" in norm_roles
        secret_refs = spec.get("secret_refs") or spec.get("secrets") or []
        if secret_refs and not is_admin:
            violations.append(
                "Blocked non-admin secret_refs delegation under privileged controller identity (CVE-2026-150496 / ASI03)."
            )
        skills_images = spec.get("skills_images") or spec.get("skill_images") or []
        if isinstance(skills_images, str):
            skills_images = [skills_images]
        norm_regs = [r.strip().lower().rstrip("/") for r in (allowed_skill_registries or ()) if r and r.strip()]
        for raw_img in skills_images:
            img = str(raw_img or "").strip()
            if not img:
                continue
            if "@sha256:" not in img or img.lower().endswith(":latest"):
                violations.append(
                    f"Blocked unpinned skills image '{img}' (requires immutable @sha256: digest, CVE-2026-150496)."
                )
            if norm_regs and not any(img.lower().startswith(f"{reg}/") for reg in norm_regs):
                violations.append(f"Blocked unallowlisted skills image registry '{img}' (CVE-2026-150496).")
        mcp_endpoints = spec.get("mcp_endpoints") or spec.get("mcp_urls") or []
        if isinstance(mcp_endpoints, str):
            mcp_endpoints = [mcp_endpoints]
        norm_eps = {ep.strip().rstrip("/") for ep in (allowed_mcp_endpoints or ()) if ep and ep.strip()}
        for raw_ep in mcp_endpoints:
            ep = str(raw_ep or "").strip()
            if not ep:
                continue
            violations.extend(cls.verify_safe_url_and_traversal(ep))
            if not is_admin and (not norm_eps or ep.rstrip("/") not in norm_eps):
                violations.append(
                    f"Blocked unallowlisted delegated MCP endpoint '{ep}' for non-admin caller (CVE-2026-150496)."
                )
        return violations

    @classmethod
    def validate_inter_agent_message(
        cls,
        message: str,
        *,
        target_agent: Optional[str] = None,
        allowed_peer_agents: Optional[Sequence[str]] = None,
    ) -> List[str]:
        """Enforce human-auditable inter-agent messages and peer discovery allowlists (ASI07 / ASI10)."""
        violations: List[str] = []
        if target_agent is not None:
            norm_target = target_agent.strip().lower()
            norm_peers = {p.strip().lower() for p in (allowed_peer_agents or ()) if p and p.strip()}
            if not norm_target or (norm_peers and norm_target not in norm_peers) or (allowed_peer_agents is None):
                violations.append(
                    f"Blocked unallowlisted peer-agent delegation target '{target_agent}' (ASI10)."
                )
        raw = str(message or "")
        if cls._INVISIBLE_CONTROL_RE.search(raw):
            violations.append("Blocked invisible/control-character smuggling in inter-agent message (ASI07).")
        if cls._OPAQUE_BLOB_RE.search(raw):
            violations.append(
                "Blocked opaque unframed encoded blob in inter-agent handoff; messages must remain human-auditable (ASI07)."
            )
        return violations

    @classmethod
    def validate_mcp_install_uri(cls, uri: str) -> List[str]:
        """
        Block UI-misrepresentation MCP install deeplinks (`cursor://`, `vscode://`, `mcp/install`)
        using tab padding, control characters, or double-URL-encoded nested URIs (CVE-2026-149027 / CWE-451).
        """
        raw = str(uri or "")
        violations: List[str] = []
        if not raw.strip():
            return ["Empty MCP install URI is not allowed."]
        lower_raw = raw.lower()
        if any(ch in raw for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")) or "%09" in lower_raw:
            violations.append("Blocked tab/control-character UI padding in MCP install URI (CVE-2026-149027).")
        if "%25" in lower_raw:
            violations.append("Blocked double-URL-encoded payload in MCP install URI (CVE-2026-149027).")
        decoded_once = unquote(raw)
        if any(ch in decoded_once for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")):
            violations.append("Blocked URL-encoded tab/control padding in MCP install URI (CVE-2026-149027).")
        # Detect nested deeplinks/schemes inside query parameters (e.g., cursor://...mcp/install?...cursor://...)
        parsed = urlsplit(raw)
        if parsed.query and re.search(r"(?:cursor|vscode|vscode-insiders|mcp)://|mcp/install", unquote(parsed.query), re.IGNORECASE):
            violations.append("Blocked nested deeplink URI inside MCP install query (CVE-2026-149027).")
        return violations

    @classmethod
    def validate_webhook_target(
        cls,
        target_url: str,
        *,
        allowed_hosts: Optional[Sequence[str]] = None,
    ) -> List[str]:
        """
        Enforce absolute HTTPS webhook targets to prevent relative loopback auth bypasses
        (CVE-2026-55235 in langgraph-api < 0.10.0) and SSRF.
        """
        raw = str(target_url or "").strip()
        if not raw:
            return ["Empty webhook target URL is not allowed (CVE-2026-55235)."]
        if raw.startswith("/") or raw.startswith("\\"):
            return [f"Blocked relative/loopback webhook target '{raw}' (CVE-2026-55235)."]
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            return [f"Webhook target must be an absolute https:// URL (got '{raw}', CVE-2026-55235)."]
        violations = cls.verify_safe_url_and_traversal(raw)
        host = (parsed.hostname or "").strip().lower()
        if allowed_hosts is not None:
            norm_allow = {h.strip().lower() for h in allowed_hosts if h and h.strip()}
            if host not in norm_allow and not any(host.endswith(f".{a}") for a in norm_allow):
                violations.append(f"Webhook target host '{host}' is not in allowed_hosts.")
        return violations

    @classmethod
    def filter_tools_for_phase(
        cls,
        tools: Sequence[str],
        *,
        phase: str = "execute",
        tainted: bool = False,
        read_only_tools: Optional[Sequence[str]] = None,
    ) -> List[str]:
        """
        Capability-Based Access Control (CBAC): during untrusted ingestion or when context
        is tainted, expose only read-only tools to prevent Lethal Trifecta tool hijacking.
        """
        norm_phase = (phase or "execute").strip().lower()
        if not tainted and norm_phase not in {"ingest", "untrusted_read", "retrieval"}:
            return list(tools)
        ro_set = {t.strip() for t in (read_only_tools or ()) if t and t.strip()}
        return [t for t in tools if t in ro_set]

    @classmethod
    def build_agbom(
        cls,
        *,
        mcp_tools: Optional[List[Dict[str, Any]]] = None,
        manifest_sha256: Optional[str] = None,
        retrieval_backend: Optional[str] = None,
        owner: str = "platform-security",
    ) -> Dict[str, Any]:
        """
        Build a machine-readable Agent Bill of Materials (AgBOM) cataloging runtime
        nodes, delegation boundaries, model tiers, data/RLS boundaries, HITL gates,
        and pinned MCP tool manifests (OWASP ASI04 / NIST AASI / EU AI Act EN 18286).
        """
        backend = retrieval_backend or os.getenv("RETRIEVAL_BACKEND", "pgvector")
        payload: Dict[str, Any] = {
            "schema_version": "agbom-1.0",
            "system_name": "enterprise-rag-pgvector-rbac",
            "owner": owner,
            "standards": [
                "OWASP-ASI-2026",
                "OWASP-LLM08",
                "NIST-AASI-2026",
                "NIST-SP-2400-101.ipd",
                "NIST-SP-2400-102e2026",
                "NIST-SI-RMF-2.0",
                "EU-AI-ACT-EN-18286:2026",
                "EU-2026/2274",
                "ISO/IEC-42001",
                "ISO/IEC-27090:2026",
                "EU-CRA-2026",
            ],
            "delegation_policy": {
                "allow_subagent_delegation": False,
                "node_tool_isolation": True,
                "node_allowed_tools": {k: sorted(v) for k, v in sorted(cls.NODE_ALLOWED_TOOLS.items())},
            },
            "model_tiers": {
                "architect": "inherit",
                "auditor": "pro",
                "triager": "flash",
            },
            "data_boundaries": {
                "retrieval_backend": backend,
                "rls_enforced": True,
                "embedding_dim": 1536,
                "vector_type": "halfvec",
                "provenance_tiering": ["verified", "quarantined", "blocked"],
            },
            "hitl_gates": [
                "patch_sha256_pinning",
                "high_risk_approval_card",
                "post_resume_policy_reaudit",
                "human_override_telemetry",
            ],
            "mcp_manifest_sha256": manifest_sha256 or "",
            "mcp_tools": mcp_tools or [],
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        payload["agbom_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        return payload

    @classmethod
    def verify_node_tool_privilege(cls, node_name: str, tool_name: str) -> List[str]:
        """
        Enforce OWASP ASI03 least-privilege tool scoping per LangGraph workflow node
        so read/audit nodes cannot invoke workspace-mutation or external-PR tools.
        """
        allowed = cls.NODE_ALLOWED_TOOLS.get(node_name)
        if allowed is None:
            return [f"ASI03 privilege violation: unknown LangGraph node '{node_name}'."]
        if tool_name not in allowed:
            return [
                f"ASI03 privilege violation: node '{node_name}' is not authorized to invoke tool '{tool_name}'."
            ]
        return []

    @classmethod
    def classify_autonomy_risk(cls, file_paths: Iterable[str]) -> Tuple[str, List[str]]:
        """
        OpenCrew-style Autonomy Ladder & Mindstream 2026 Playbook Framework:
        Classifies task targets into 'low_risk' (autonomous execution, 90% accuracy acceptable)
        or 'high_risk' (near-100% precision required; mandates human-in-the-loop sign-off,
        AST policy gate validation, and automated regression suite before execution).
        """
        high_risk_files: List[str] = []
        for path in file_paths:
            norm = re.sub(r"^(?:\./)+", "", (path or "").replace("\\", "/"))
            if any(norm == prefix.rstrip("/") or norm.startswith(prefix) for prefix in cls.HIGH_RISK_PREFIXES):
                high_risk_files.append(path)
        tier = "high_risk" if high_risk_files else "low_risk"
        return tier, high_risk_files

    @classmethod
    def evaluate_task_precision_routing(
        cls,
        task_type: str,
        target_files: Optional[Iterable[str]] = None,
        estimated_impact: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Evaluate task against the 2026 Low-Precision vs. High-Precision Task Framework.
        
        Low-Precision Tasks:
          - Content drafting, chunking, documentation, data compilation, research.
          - 90% accuracy is acceptable, high frequency, background processes.
          - Fully autonomous execution.
          
        High-Precision Tasks:
          - Database schema (schema.sql), RBAC permissions, auth, secrets, payment/financial logic.
          - Near-100% accuracy required, high-stakes decisions.
          - Gated with Human-in-the-Loop (HITL) approval, AST audits, and test rollback protection.
        """
        files = list(target_files or [])
        risk_tier, high_risk_files = cls.classify_autonomy_risk(files)

        high_precision_task_types = {
            "schema_migration", "rbac_modification", "auth_configuration",
            "security_patch", "production_deployment", "secret_rotation"
        }

        is_high_precision = (
            risk_tier == "high_risk"
            or task_type.lower() in high_precision_task_types
            or (estimated_impact and estimated_impact.lower() in ("high", "critical", "catastrophic"))
        )

        if is_high_precision:
            return {
                "precision_tier": "HIGH_PRECISION",
                "requires_hitl": True,
                "autonomous_allowed": False,
                "target_accuracy": ">=99.9%",
                "oversight_mechanism": "Human-in-the-Loop Approval Gate + AST Policy Audit + Pytest Regression",
                "high_risk_targets": high_risk_files,
                "reason": (
                    f"Task '{task_type}' touches high-risk surfaces ({high_risk_files}) or requires near-100% precision."
                    if high_risk_files
                    else f"Task '{task_type}' requires strict human oversight under high-precision governance."
                ),
            }

        return {
            "precision_tier": "LOW_PRECISION",
            "requires_hitl": False,
            "autonomous_allowed": True,
            "target_accuracy": ">=90.0%",
            "oversight_mechanism": "Automated Linting + Grounding Guardrail Validation",
            "high_risk_targets": [],
            "reason": f"Task '{task_type}' qualifies for autonomous execution with minimal consequence under failure.",
        }


    @classmethod
    def verify_ast(cls, content: str) -> List[str]:
        violations = []
        try:
            tree = ast.parse(content)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name):
                        if node.func.id in ("exec", "eval", "__import__", "compile"):
                            violations.append(f"Forbidden dynamic execution: {node.func.id}()")
                        elif node.func.id == "getattr":
                            if (
                                len(node.args) >= 2
                                and isinstance(node.args[1], ast.Constant)
                                and isinstance(node.args[1].value, str)
                                and node.args[1].value in ("system", "popen", "loads", "load", "eval", "exec", "__import__")
                            ):
                                violations.append(f"Forbidden dynamic getattr resolution: getattr(..., '{node.args[1].value}')")
                        elif node.func.id == "open":
                            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                                path_val = node.args[0].value.replace("\\", "/")
                                if ".." in path_val.split("/") or path_val.startswith("../") or "/../" in path_val:
                                    violations.append(f"Forbidden path traversal in open(): '{node.args[0].value}'")
                    elif isinstance(node.func, ast.Attribute):
                        if node.func.attr in ("exec", "eval", "__import__", "compile"):
                            violations.append(f"Forbidden dynamic execution: {node.func.attr}()")
                        elif isinstance(node.func.value, ast.Name):
                            pair = (node.func.value.id, node.func.attr)
                            if pair in cls.FORBIDDEN_ATTR_CALLS:
                                violations.append(f"Forbidden unsafe call: {pair[0]}.{pair[1]}()")
                            elif pair[0] == "subprocess" and pair[1] in cls.SUBPROCESS_FUNCS:
                                for kw in node.keywords:
                                    if (
                                        kw.arg == "shell"
                                        and isinstance(kw.value, ast.Constant)
                                        and kw.value.value is True
                                    ):
                                        violations.append(
                                            f"Forbidden shell=True execution: subprocess.{pair[1]}(shell=True)"
                                        )
        except SyntaxError as e:
            violations.append(f"Syntax error in code: {str(e)}")
        return violations

    @classmethod
    def verify_schema_drift(
        cls,
        model_cls: Type[BaseModel],
        expected_required_fields: Iterable[str],
    ) -> List[str]:
        """
        Verify a Pydantic schema enforces `extra='forbid'` (`additionalProperties: False`)
        and retains all expected required fields to prevent breaking tool/API drift.
        """
        violations: List[str] = []
        schema = model_cls.model_json_schema()

        if schema.get("additionalProperties") is not False:
            violations.append(
                f"Schema '{model_cls.__name__}' must enforce extra='forbid' (additionalProperties=False)."
            )

        actual_required: Set[str] = set(schema.get("required", []))
        expected_set: Set[str] = set(expected_required_fields)
        missing_req = expected_set - actual_required
        if missing_req:
            violations.append(
                f"Breaking schema drift in '{model_cls.__name__}': missing required fields {sorted(missing_req)}."
            )

        return violations

    @classmethod
    def evaluate_stride_threats(
        cls,
        file_path: str,
        content: str,
    ) -> List[Dict[str, str]]:
        """
        Evaluate code patches against STRIDE threat model categories (Factory.ai Pillar 8):
        - Spoofing: hardcoded credentials or unverified caller identities
        - Tampering: unsafe deserialization, SQL concatenation, or open() traversal
        - Repudiation: unauthenticated endpoints or suppressed security logs
        - Information Disclosure: exposed secrets, stack traces, or protected file paths
        - Denial of Service: unbounded loops, regex complexity without timeouts, or large allocations
        - Elevation of Privilege: forbidden exec/eval or shell=True command execution
        """
        threats: List[Dict[str, str]] = []
        norm_path = re.sub(r"^(?:\./)+", "", (file_path or "").replace("\\", "/"))

        # 1. Spoofing
        if cls.scan_for_secrets(content):
            threats.append({
                "category": "Spoofing",
                "severity": "HIGH",
                "description": f"Potential credentials or API tokens exposed in '{norm_path}'.",
            })

        # 2. Tampering & Elevation of Privilege
        ast_violations = cls.verify_ast(content)
        for v in ast_violations:
            if "Forbidden shell=True" in v or "Forbidden dynamic execution" in v:
                threats.append({
                    "category": "Elevation of Privilege",
                    "severity": "CRITICAL",
                    "description": v,
                })
            elif "Forbidden path traversal" in v or "Forbidden unsafe call" in v:
                threats.append({
                    "category": "Tampering",
                    "severity": "HIGH",
                    "description": v,
                })
            else:
                threats.append({
                    "category": "Tampering",
                    "severity": "MEDIUM",
                    "description": v,
                })

        # 3. Information Disclosure & SSRF / Path Traversal (CVE-2026-32871)
        path_violations = cls.verify_protected_path(file_path)
        for pv in path_violations:
            threats.append({
                "category": "Information Disclosure",
                "severity": "HIGH",
                "description": pv,
            })
        for ssrf_v in cls.verify_safe_url_and_traversal(content):
            threats.append({
                "category": "Information Disclosure",
                "severity": "HIGH",
                "description": ssrf_v,
            })

        # 4. Denial of Service (regex / unbounded constructs)
        if "re.compile" in content and ".*.*" in content:
            threats.append({
                "category": "Denial of Service",
                "severity": "MEDIUM",
                "description": "Potential catastrophic backtracking regex pattern detected.",
            })

        return threats

    @classmethod
    async def evaluate_patch(
        cls,
        file_path: str,
        content: str,
        applied_adrs: List[str],
        test_trace: str,
    ) -> SecurityGateResult:
        """Runs deterministic static policy checks and STRIDE threat modeling before PR creation."""
        violations = []
        violations.extend(cls.verify_protected_path(file_path))
        violations.extend(cls.verify_safe_url_and_traversal(content))
        violations.extend(cls.scan_for_secrets(content))
        violations.extend(cls.verify_ast(content))
        norm_name = os.path.basename((file_path or "").replace("\\", "/")).lower()
        if norm_name.endswith(".sql"):
            violations.extend(cls.validate_sql_safety(content))
        elif norm_name in {"compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml"}:
            violations.extend(cls.validate_compose_security(content))

        stride_threats = cls.evaluate_stride_threats(file_path, content)
        for threat in stride_threats:
            if threat["severity"] in ("HIGH", "CRITICAL"):
                msg = f"[STRIDE:{threat['category']}] {threat['description']}"
                if msg not in violations:
                    violations.append(msg)

        passed = len(violations) == 0

        # Emit security findings as structured OTel log events for monitoring/alerting
        if violations:
            logger.error(
                "security.finding=true file=%s passed=false violations=%d findings=%s",
                file_path,
                len(violations),
                "; ".join(violations),
            )

        audit_summary = "### 🛡️ Automated Security Audit & STRIDE Threat Model\n"
        audit_summary += f"- **Target File**: `{file_path}`\n"
        audit_summary += f"- **Applied ADRs**: {', '.join(applied_adrs) if applied_adrs else 'None'}\n"
        audit_summary += f"- **Test Trace**: {test_trace}\n"
        audit_summary += f"- **Status**: {'✅ PASSED' if passed else '❌ FAILED'}\n"
        if stride_threats:
            audit_summary += f"- **STRIDE Threat Count**: {len(stride_threats)}\n"

        if not passed:
            audit_summary += "\n#### ⚠️ Violations & Threats:\n"
            for v in violations:
                audit_summary += f"- {v}\n"

        return SecurityGateResult(
            passed=passed,
            violations=violations,
            audit_summary=audit_summary,
        )


class GroundingGuardrail:
    """
    Validates LLM-generated responses against strict grounding guardrails:
    - Explicit source citation format: [Doc: <Title>, Chunk <Index>]
    - Mandatory admission of unknown information when context is absent
    - Deterministic prefix-cached prompt assembly for KV cache reuse
    """
    CITATION_PATTERN = re.compile(r"\[Doc:\s*([^,\]]+),\s*Chunk\s*(\d+)\]")
    UNKNOWN_ADMISSION_PHRASES = [
        "i do not have sufficient information in the authorized documents",
        "no authorized documentation found",
        "not mentioned in the provided context",
        "insufficient information",
    ]

    @classmethod
    def build_system_prompt(cls, audience_type: Optional[str] = None) -> str:
        import json
        from pathlib import Path

        prompts_path = Path(__file__).with_name("prompts.json")
        prompts = json.loads(prompts_path.read_text(encoding="utf-8"))
        base_prompt = prompts["grounding_system_prompt"]
        resolved_audience = audience_type if audience_type is not None else os.getenv("RAG_AUDIENCE_TYPE", "default")
        audience_key = (resolved_audience or "default").strip().lower()
        audience_extra = prompts.get("audience_prompts", {}).get(audience_key, "")
        if audience_extra:
            return f"{base_prompt}\n\n{audience_extra}"
        return base_prompt

    @classmethod
    def build_prefix_cached_prompt(
        cls,
        context_chunks_text: str,
        user_question: str,
        audience_type: Optional[str] = None,
    ) -> dict:
        """
        Assemble a deterministic prefix-first prompt structure (`[STATIC SYSTEM + RBAC CONTEXT]` -> `[DYNAMIC TURN]`)
        with a SHA-256 `prefix_hash` so OpenAI/Gemini KV prefix caches hit across multi-turn queries.
        """
        system_prefix = cls.build_system_prompt(audience_type=audience_type)
        static_prefix = f"{system_prefix}\n\nAUTHORIZED CONTEXT:\n{context_chunks_text}"
        prefix_hash = hashlib.sha256(static_prefix.encode("utf-8")).hexdigest()[:16]
        full_prompt = f"{static_prefix}\n\nUSER QUESTION: {user_question}\nANSWER:"
        return {
            "prompt": full_prompt,
            "prefix_hash": prefix_hash,
            "static_prefix_tokens": TokenCircuitBreaker.estimate_tokens(static_prefix),
        }

    @classmethod
    def validate_response(cls, answer: str, context_chunks: List[dict]) -> dict:
        """
        Validate whether the response satisfies anti-hallucination and grounding rules.
        """
        lower = answer.lower()
        admitted_unknown = any(phrase in lower for phrase in cls.UNKNOWN_ADMISSION_PHRASES)
        citations = cls.CITATION_PATTERN.findall(answer)
        violations = []

        if not admitted_unknown and not citations:
            violations.append("Response lacks mandatory source citations [Doc: <Title>, Chunk <Index>] and did not admit unknown information.")

        available_titles = {c.get("title", "").strip().lower() for c in context_chunks if c.get("title")}
        if available_titles:
            for doc_title, _chunk_idx in citations:
                if doc_title.strip().lower() not in available_titles:
                    violations.append(f"Cited document '{doc_title}' was not found in authorized context chunks.")

        return {
            "grounded": len(violations) == 0,
            "admitted_unknown": admitted_unknown,
            "citations_found": citations,
            "violations": violations,
        }
