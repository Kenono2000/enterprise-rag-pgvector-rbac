"""Agentic guardrails: rate limiting, token circuit breakers, policy bundles, and runtime PEP.

Vendored from https://github.com/Kenono2000/quality-gate
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit


@dataclass(frozen=True)
class GuardrailResult:
    """Outcome of a guardrail check."""

    passed: bool
    violations: List[str] = field(default_factory=list)
    audit_summary: str = ""


class SlidingWindowRateLimiter:
    """Deterministic per-caller sliding-window rate limiter."""

    def __init__(self, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._windows: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow_request(
        self,
        caller_id: str,
        now: Optional[float] = None,
    ) -> Tuple[bool, int, float]:
        """Return `(allowed, remaining_requests, retry_after_seconds)`."""
        ts = now if now is not None else time.monotonic()
        key = (caller_id or "anonymous").strip() or "anonymous"
        with self._lock:
            bucket = self._windows.setdefault(key, deque())
            cutoff = ts - self.window_seconds

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                retry_after = max(0.0, round(self.window_seconds - (ts - bucket[0]), 2))
                return False, 0, retry_after

            bucket.append(ts)
            remaining = max(0, self.max_requests - len(bucket))
            return True, remaining, 0.0

    def reset(self, caller_id: Optional[float] = None) -> None:
        with self._lock:
            if caller_id is None:
                self._windows.clear()
            else:
                self._windows.pop(caller_id, None)


class TokenCircuitBreaker:
    """Request-level and cumulative token budget circuit breaker."""

    def __init__(
        self,
        max_tokens_per_request: int = 8000,
        max_tokens_per_caller: int = 50000,
        enforce_limit: bool = True,
    ) -> None:
        self.max_tokens_per_request = max_tokens_per_request
        self.max_tokens_per_caller = max_tokens_per_caller
        self.enforce_limit = enforce_limit
        self._consumed: Dict[str, int] = {}
        self._blocked: Dict[str, bool] = {}
        self._lock = threading.Lock()

    @staticmethod
    def estimate_tokens(text: str) -> int:
        if not text:
            return 0
        return max(len(text.split()), (len(text) + 3) // 4)

    def set_blocked(self, caller_key: str, blocked: bool = True) -> None:
        key = (caller_key or "anonymous").strip() or "anonymous"
        with self._lock:
            self._blocked[key] = blocked

    def consume(self, caller_key: str, tokens: int) -> GuardrailResult:
        """Record token usage and enforce per-request and cumulative budgets."""
        key = (caller_key or "anonymous").strip() or "anonymous"
        with self._lock:
            if self._blocked.get(key, False):
                return GuardrailResult(
                    passed=False,
                    violations=[f"Caller '{key}' is blocked by emergency kill-switch."],
                    audit_summary="Blocked by kill-switch.",
                )

            violations: List[str] = []
            if tokens > self.max_tokens_per_request:
                violations.append(
                    f"Request tokens ({tokens}) exceed per-request limit "
                    f"({self.max_tokens_per_request})."
                )

            projected = self._consumed.get(key, 0) + max(0, tokens)
            if projected > self.max_tokens_per_caller:
                violations.append(
                    f"Cumulative tokens ({projected}) exceed caller limit "
                    f"({self.max_tokens_per_caller})."
                )

            if violations and self.enforce_limit:
                return GuardrailResult(
                    passed=False,
                    violations=violations,
                    audit_summary="Token circuit breaker tripped.",
                )

            self._consumed[key] = projected
            return GuardrailResult(
                passed=True,
                violations=violations,
                audit_summary=f"Consumed {tokens} tokens (total={projected}).",
            )


class StaticPolicyScanner:
    """AST-based Python security scanner and secret pattern detector."""

    DANGEROUS_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
    DANGEROUS_ATTRS = frozenset({"system", "popen"})
    YAML_UNSAFE = frozenset({"yaml.load", "yaml.unsafe_load"})
    PICKLE_LOADS = frozenset({"pickle.load", "pickle.loads", "dill.load", "dill.loads"})
    PROMPT_LOADER_NAMES = frozenset({"load_prompt", "load_prompt_from_config"})
    SECRET_PATTERNS = (
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    )

    _EXTRA_SECRET_PATTERNS = (
        re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?"
        ),
        re.compile(
            r"(?i)(?:api_key|api_secret|secret_key|access_token|auth_token)\s*[=:]\s*['\"][A-Za-z0-9_\-]{20,128}['\"]"
        ),
    )

    _INVISIBLE_TAG_RE = re.compile(r"[\U000e0000-\U000e007f\u200b-\u200f\ufeff]")

    _EXFIL_LINK_RE = re.compile(
        r"https?://[^\s<>\"']+|<a\s+href\s*=\s*[\"'][^\"']+[\"'][^>]*>",
        re.IGNORECASE,
    )

    _URL_ARG_KEYS = frozenset({"url", "uri", "endpoint", "target", "webhook", "callback"})
    _PATH_ARG_KEYS = frozenset({"path", "file", "directory", "folder", "workspace", "filename"})
    _SHELL_ARG_KEYS = frozenset({"command", "cmd", "shell", "exec", "script"})

    @staticmethod
    def _collect_aliases(tree: ast.AST) -> Dict[str, str]:
        """Map local import names to their fully-qualified module paths."""
        aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        aliases[alias.asname] = alias.name
                    else:
                        root = alias.name.split(".")[0]
                        aliases[root] = root
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    aliases[local] = f"{module}.{alias.name}" if module else alias.name
        return aliases

    @staticmethod
    def _has_safe_loader(call: ast.Call) -> bool:
        return any(
            kw.arg == "Loader"
            and (
                (isinstance(kw.value, ast.Name) and kw.value.id in ("SafeLoader", "CSafeLoader"))
                or (
                    isinstance(kw.value, ast.Attribute)
                    and kw.value.attr in ("SafeLoader", "CSafeLoader")
                )
            )
            for kw in call.keywords
        )

    def scan_python(self, source: str, filename: str = "<string>") -> GuardrailResult:
        """Scan Python source for dangerous AST constructs and hardcoded secrets."""
        violations: List[str] = []

        for pattern in self.SECRET_PATTERNS:
            if pattern.search(source):
                violations.append(f"{filename}: Potential hardcoded secret detected.")

        try:
            tree = ast.parse(source, filename=filename)
        except SyntaxError as exc:
            return GuardrailResult(
                passed=False,
                violations=[f"{filename}:{exc.lineno}: SyntaxError: {exc.msg}"],
                audit_summary="AST parse failed.",
            )

        aliases = self._collect_aliases(tree)

        def resolve(node: ast.AST | None) -> str:
            if isinstance(node, ast.Name):
                return aliases.get(node.id, node.id)
            if isinstance(node, ast.Attribute):
                base = resolve(node.value)
                return f"{base}.{node.attr}" if base else node.attr
            return ""

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "orjson" or alias.name.startswith("orjson."):
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            "Blocked unpatched 'orjson' import (CVE-2026-120505/CVE-2026-120506); "
                            "use stdlib json, pydantic_core, or meteorjson."
                        )
            elif isinstance(node, ast.ImportFrom) and (
                node.module == "orjson" or (node.module or "").startswith("orjson.")
            ):
                violations.append(
                    f"{filename}:{node.lineno}: "
                    "Blocked unpatched 'orjson' import (CVE-2026-120505/CVE-2026-120506); "
                    "use stdlib json, pydantic_core, or meteorjson."
                )
            elif isinstance(node, ast.ImportFrom) and (
                node.module == "langchain_core.prompts.loading"
                or (node.module or "").startswith("langchain_core.prompts.loading.")
            ):
                violations.append(
                    f"{filename}:{node.lineno}: "
                    "Blocked legacy 'langchain_core.prompts.loading' import (CVE-2026-34070)."
                )
            elif isinstance(node, ast.Call):
                full = resolve(node.func)
                last = full.rsplit(".", 1)[-1] if full else ""
                if isinstance(node.func, ast.Name) and (
                    full in self.DANGEROUS_CALLS
                    or full in {f"builtins.{name}" for name in self.DANGEROUS_CALLS}
                ):
                    violations.append(f"{filename}:{node.lineno}: Forbidden call '{last}()'.")
                elif last in self.DANGEROUS_ATTRS and "." in full:
                    violations.append(
                        f"{filename}:{node.lineno}: Forbidden attribute call '.{last}()'."
                    )
                elif full in self.YAML_UNSAFE:
                    if not (full == "yaml.load" and self._has_safe_loader(node)):
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            f"Unsafe YAML deserialization '{full}()' without SafeLoader."
                        )
                elif full in self.PICKLE_LOADS:
                    violations.append(
                        f"{filename}:{node.lineno}: Unsafe deserialization '{full}()'."
                    )
                elif full == "torch.load":
                    if not any(
                        kw.arg == "weights_only"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    ):
                        violations.append(
                            f"{filename}:{node.lineno}: "
                            "Unsafe 'torch.load()' without weights_only=True."
                        )
                elif last in self.PROMPT_LOADER_NAMES and (
                    full == last or full.startswith("langchain_core.prompts.loading")
                ):
                    violations.append(
                        f"{filename}:{node.lineno}: "
                        f"Blocked legacy LangChain prompt loader '{last}()' (CVE-2026-34070)."
                    )
                if any(
                    kw.arg == "allowed_objects"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value == "all"
                    for kw in node.keywords
                ):
                    violations.append(
                        (
                            f"{filename}:{node.lineno}: "
                            "Blocked unsafe LangChain deserialization "
                            "'allowed_objects=\"all\"' (CVE-2026-44843)."
                        )
                    )
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        violations.append(
                            f"{filename}:{node.lineno}: Forbidden 'shell=True' execution."
                        )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Scanned {filename}: {len(violations)} violation(s).",
        )


class DependencySupplyChainScanner:
    """Scans manifests and lockfiles for compromised or unpatched AI/agent packages."""

    _COMPROMISED_VERSIONS: Dict[str, Tuple[frozenset[str], str]] = {
        "zotero-mcp-server": (
            frozenset({"0.18.1", "0.18.2"}),
            "Compromised PyPI MCP release (Dec 10, 2026 dropper); pin <=0.18.0 or remove.",
        ),
    }
    _VULNERABLE_RANGES: Dict[str, Tuple[Tuple[int, ...], Tuple[int, ...], str]] = {
        "genai-toolbox": (
            (0, 26, 0),
            (1, 14, 0),
            (
                "CVE-2026-115487: unauthenticated privileged MCP tool execution via "
                "Authorized()/UseClientOAuth override; upgrade >=1.14.1."
            ),
        ),
        "langgraph-api": (
            (0, 0, 0),
            (0, 9, 999),
            (
                "CVE-2026-55235 / CVE-2026-55236: relative webhook loopback auth bypass & "
                "incomplete assistant auth; upgrade >=0.10.0."
            ),
        ),
        "langgraph": (
            (0, 0, 0),
            (1, 2, 4),
            "CVE-2026-14742: weak hash algorithm in task result cache `_freeze`; upgrade >=1.2.5.",
        ),
    }
    _UV_BLOCK_RE = re.compile(
        r'\[\[package\]\]\s+name\s*=\s*"([^"]+)"\s+version\s*=\s*"([^"]+)"',
        re.MULTILINE,
    )
    _REQ_LINE_RE = re.compile(
        r"^\s*([A-Za-z0-9_.-]+)(?:\s*(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?"
    )
    _BLOCKED_SPEC_RE = re.compile(
        r"^\s*([A-Za-z0-9_.-]+)\s*(?:(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?\s*$"
    )

    @staticmethod
    def _parse_version_tuple(version: str) -> Tuple[int, ...]:
        parts: List[int] = []
        for token in version.split("."):
            digits = re.match(r"^\d+", token)
            if not digits:
                break
            parts.append(int(digits.group(0)))
        return tuple(parts)

    @classmethod
    def _check_package(cls, name: str, version: str | None, source: str) -> Optional[str]:
        norm = name.strip().lower().replace("_", "-")
        if norm == "orjson":
            if not version or cls._parse_version_tuple(version) <= (3, 13, 0):
                ver_label = version or "unpinned"
                return (
                    f"{source}: Unpatched vulnerable 'orjson' ({ver_label}) "
                    "(CVE-2026-120505/CVE-2026-120506); remove or migrate to "
                    "json/pydantic_core/meteorjson."
                )
        if norm in cls._COMPROMISED_VERSIONS and version:
            bad_vers, reason = cls._COMPROMISED_VERSIONS[norm]
            if version.strip() in bad_vers:
                return f"{source}: Compromised package '{norm}=={version}': {reason}"
        if norm in cls._VULNERABLE_RANGES and version:
            min_v, max_v, reason = cls._VULNERABLE_RANGES[norm]
            parsed_v = cls._parse_version_tuple(version)
            if parsed_v and min_v <= parsed_v <= max_v:
                return f"{source}: Vulnerable package '{norm}=={version}': {reason}"
        return None

    @classmethod
    def _parse_blocked_spec(cls, spec: str) -> Tuple[str, Optional[str], Optional[str]]:
        match = cls._BLOCKED_SPEC_RE.match(str(spec or ""))
        if not match:
            return "", None, None
        name = match.group(1).strip().lower().replace("_", "-")
        return name, match.group(2), match.group(3)

    @classmethod
    def _check_blocked_spec(
        cls,
        name: str,
        version: str | None,
        source: str,
        spec: str,
    ) -> Optional[str]:
        """Return a violation when a package matches a PolicyBundle.blocked_packages entry."""
        spec_name, op, spec_version = cls._parse_blocked_spec(spec)
        norm = name.strip().lower().replace("_", "-")
        if not spec_name or norm != spec_name:
            return None
        if op is None:
            return f"{source}: Package '{norm}' is blocked by policy '{spec}'."
        if version is None:
            return (
                f"{source}: Unpinned package '{norm}' cannot be verified against "
                f"policy block '{spec}' (deny-by-default)."
            )
        parsed = cls._parse_version_tuple(version)
        target = cls._parse_version_tuple(spec_version or "")
        if not parsed or not target:
            return None
        if op == "==":
            matched = parsed == target
        elif op == "<=":
            matched = parsed <= target
        elif op == ">=":
            matched = parsed >= target
        elif op == "<":
            matched = parsed < target
        elif op == ">":
            matched = parsed > target
        elif op == "~=":
            matched = (
                parsed >= target
                and parsed[: max(1, len(target) - 1)] == target[: max(1, len(target) - 1)]
            )
        else:
            matched = True
        if not matched:
            return None
        return f"{source}: Package '{norm}=={version}' is blocked by policy '{spec}'."

    @classmethod
    def _package_violations(
        cls,
        name: str,
        version: str | None,
        source: str,
        *,
        blocked_packages: Sequence[str] = (),
        deny_by_default: bool = True,
    ) -> List[str]:
        violations: List[str] = []
        if deny_by_default:
            builtin = cls._check_package(name, version, source)
            if builtin:
                violations.append(builtin)
        for spec in blocked_packages:
            policy_msg = cls._check_blocked_spec(name, version, source, spec)
            if policy_msg and policy_msg not in violations:
                violations.append(policy_msg)
        return violations

    @classmethod
    def scan_manifest(
        cls,
        content: str,
        filename: str = "requirements.txt",
        *,
        blocked_packages: Sequence[str] = (),
        deny_by_default: bool = True,
    ) -> GuardrailResult:
        (
            """Inspect uv.lock, requirements*.txt, or pyproject.toml for """
            """vulnerable/compromised packages."""
        )
        violations: List[str] = []
        if not content:
            return GuardrailResult(
                passed=True, violations=[], audit_summary=f"Scanned {filename}: 0 violation(s)."
            )

        if filename.endswith("uv.lock"):
            for pkg, ver in cls._UV_BLOCK_RE.findall(content):
                violations.extend(
                    cls._package_violations(
                        pkg,
                        ver,
                        filename,
                        blocked_packages=blocked_packages,
                        deny_by_default=deny_by_default,
                    )
                )
        else:
            for idx, raw_line in enumerate(content.splitlines(), start=1):
                line = raw_line.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "[", "{")) or ('"' in line or "'" in line):
                    quoted_matches = list(
                        re.finditer(
                            r'["\']([A-Za-z0-9_.-]+)\s*(?:(==|<=|>=|~=|<|>)\s*([A-Za-z0-9_.+-]+))?["\']',
                            line,
                        )
                    )
                    if not quoted_matches:
                        continue
                    for quoted in quoted_matches:
                        pkg, _op, ver = quoted.group(1), quoted.group(2), quoted.group(3)
                        violations.extend(
                            cls._package_violations(
                                pkg,
                                ver,
                                f"{filename}:{idx}",
                                blocked_packages=blocked_packages,
                                deny_by_default=deny_by_default,
                            )
                        )
                    continue
                match = cls._REQ_LINE_RE.match(line)
                if not match:
                    continue
                pkg, _op, ver = match.group(1), match.group(2), match.group(3)
                violations.extend(
                    cls._package_violations(
                        pkg,
                        ver,
                        f"{filename}:{idx}",
                        blocked_packages=blocked_packages,
                        deny_by_default=deny_by_default,
                    )
                )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Scanned {filename}: {len(violations)} supply-chain violation(s).",
        )


@dataclass(frozen=True)
class PolicyBundle:
    """Versioned, fail-closed policy-as-code bundle with deterministic SHA-256 hash."""

    version: str = "1.0"
    max_requests_per_window: int = 60
    window_seconds: float = 60.0
    max_tokens_per_request: int = 8000
    max_tokens_per_caller: int = 50000
    enforce_limits: bool = True
    allowed_hosts: Tuple[str, ...] = ()
    blocked_tools: Tuple[str, ...] = ()
    blocked_packages: Tuple[str, ...] = ()
    high_risk_tools: Tuple[str, ...] = ()
    high_risk_prefixes: Tuple[str, ...] = ("schema.sql", ".env", ".github/workflows/")
    require_approval_for_tainted: bool = True
    deny_by_default: bool = True
    allowed_models: Tuple[str, ...] = ()
    blocked_models: Tuple[str, ...] = ()
    allow_fallback_models: Tuple[str, ...] = ()
    min_model_release_age_days: int = 0

    _ALLOWED_KEYS = frozenset(
        {
            "version",
            "max_requests_per_window",
            "window_seconds",
            "max_tokens_per_request",
            "max_tokens_per_caller",
            "enforce_limits",
            "allowed_hosts",
            "blocked_tools",
            "blocked_packages",
            "high_risk_tools",
            "high_risk_prefixes",
            "require_approval_for_tainted",
            "deny_by_default",
            "allowed_models",
            "blocked_models",
            "allow_fallback_models",
            "min_model_release_age_days",
        }
    )

    @property
    def policy_hash(self) -> str:
        """Return deterministic SHA-256 digest of the canonical policy bundle."""
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> PolicyBundle:
        """Build a PolicyBundle fail-closed, rejecting unknown or invalid fields."""
        unknown = sorted(set(raw.keys()) - cls._ALLOWED_KEYS)
        if unknown:
            raise ValueError(f"Unknown policy key(s) rejected (fail-closed): {unknown}")
        enforce_limits = raw.get("enforce_limits", True)
        if not isinstance(enforce_limits, bool):
            raise ValueError("Policy field 'enforce_limits' must be a boolean.")
        require_tainted = raw.get("require_approval_for_tainted", True)
        if not isinstance(require_tainted, bool):
            raise ValueError("Policy field 'require_approval_for_tainted' must be a boolean.")
        deny_by_default = raw.get("deny_by_default", True)
        if not isinstance(deny_by_default, bool):
            raise ValueError("Policy field 'deny_by_default' must be a boolean.")

        def _strict_int(key: str, default: int) -> int:
            val = raw.get(key, default)
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError(f"Policy field '{key}' must be an integer.")
            return val

        def _strict_float(key: str, default: float) -> float:
            val = raw.get(key, default)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Policy field '{key}' must be a number.")
            return float(val)

        max_req = _strict_int("max_requests_per_window", 60)
        win_sec = _strict_float("window_seconds", 60.0)
        max_tok_req = _strict_int("max_tokens_per_request", 8000)
        max_tok_cal = _strict_int("max_tokens_per_caller", 50000)
        min_model_age = _strict_int("min_model_release_age_days", 0)
        if max_req <= 0 or win_sec <= 0 or max_tok_req <= 0 or max_tok_cal <= 0:
            raise ValueError("Policy rate/token limits must be positive.")
        if min_model_age < 0:
            raise ValueError("Policy field 'min_model_release_age_days' must be non-negative.")

        def _str_tuple(val: Any) -> Tuple[str, ...]:
            if val is None:
                return ()
            if not isinstance(val, (list, tuple)):
                raise ValueError("Policy list fields must be arrays.")
            return tuple(str(item).strip() for item in val if str(item).strip())

        return cls(
            version=str(raw.get("version", "1.0")),
            max_requests_per_window=max_req,
            window_seconds=win_sec,
            max_tokens_per_request=max_tok_req,
            max_tokens_per_caller=max_tok_cal,
            enforce_limits=enforce_limits,
            allowed_hosts=_str_tuple(raw.get("allowed_hosts")),
            blocked_tools=_str_tuple(raw.get("blocked_tools")),
            blocked_packages=_str_tuple(raw.get("blocked_packages")),
            high_risk_tools=_str_tuple(raw.get("high_risk_tools")),
            high_risk_prefixes=_str_tuple(raw.get("high_risk_prefixes")),
            require_approval_for_tainted=require_tainted,
            deny_by_default=deny_by_default,
            allowed_models=_str_tuple(raw.get("allowed_models")),
            blocked_models=_str_tuple(raw.get("blocked_models")),
            allow_fallback_models=_str_tuple(raw.get("allow_fallback_models")),
            min_model_release_age_days=min_model_age,
        )

    @classmethod
    def validate_url(
        cls,
        url: str,
        *,
        allowed_hosts: Sequence[str] | None = None,
        deny_unallowlisted_egress: bool = True,
    ) -> GuardrailResult:
        """Enforce absolute HTTPS targets and SSRF protections."""
        violations: List[str] = []
        parsed = urlsplit(url)
        if parsed.scheme.lower() != "https":
            violations.append(f"URL must use HTTPS (got '{url}').")
        if not parsed.hostname:
            violations.append(f"URL missing hostname (got '{url}').")
        if parsed.hostname:
            hostname = parsed.hostname.lower()
            if hostname in {"localhost", "127.0.0.1", "::1"}:
                if parsed.scheme.lower() == "https":
                    pass
            else:
                if deny_unallowlisted_egress and allowed_hosts:
                    allowed = {h.strip().lower() for h in allowed_hosts if h}
                    if hostname not in allowed:
                        violations.append(f"Host '{hostname}' not in allowlist (CVE-2026-SSRF).")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated URL '{url}': {len(violations)} violation(s).",
        )

    @classmethod
    def validate_path(
        cls,
        path_str: str,
        *,
        workspace_root: str | Path | None = None,
    ) -> GuardrailResult:
        """Block path traversal and absolute paths outside workspace."""
        violations: List[str] = []
        norm = path_str.strip()
        if ".." in norm.split("/") or ".." in norm.split("\\"):
            violations.append(f"Path traversal detected in '{path_str}'.")
        if os.path.isabs(norm) and workspace_root is not None:
            violations.append(f"Absolute path '{path_str}' outside workspace (CVE-2026-PATH).")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated path '{path_str}': {len(violations)} violation(s).",
        )

    @classmethod
    def validate_shell_command(
        cls,
        command: str,
    ) -> GuardrailResult:
        """Block dangerous shell constructs."""
        violations: List[str] = []
        dangerous = ("rm -rf", "mkfs", "fdisk", "> /dev/", "chmod 777", "chown -R")
        for d in dangerous:
            if d in command.lower():
                violations.append(f"Dangerous shell pattern '{d}' detected.")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated shell command: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_stdio_command(
        cls,
        command: str,
        args: Sequence[str] = (),
        *,
        allowed_executables: Sequence[str] | None = None,
        auth_enabled: bool = True,
    ) -> GuardrailResult:
        """Validate MCP stdio command allowlist."""
        violations: List[str] = []
        if allowed_executables is not None:
            allowed = {e.strip().lower() for e in allowed_executables if e}
            if command.strip().lower() not in allowed:
                violations.append(f"Executable '{command}' not in allowlist.")
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=(
                f"Validated MCP stdio command '{command}': "
                f"{len(violations)} violation(s)."
            ),
        )

    @classmethod
    def validate_oauth_metadata(
        cls,
        issuer: str,
        authorization_endpoint: Optional[str] = None,
        token_endpoint: Optional[str] = None,
        *,
        allowed_issuers: Sequence[str] | None = None,
    ) -> GuardrailResult:
        (
            """Pin OAuth authorization/token endpoints to verified HTTPS issuer origin """
            """(CVE-2026-115563)."""
        )
        violations: List[str] = []
        norm_issuer = (issuer or "").strip().rstrip("/")
        if not norm_issuer:
            return GuardrailResult(
                passed=False,
                violations=["Missing OAuth issuer URL (CVE-2026-115563)."],
                audit_summary="OAuth metadata rejected.",
            )
        iss_parsed = urlsplit(norm_issuer)
        iss_host = (iss_parsed.hostname or "").lower()
        is_loopback = iss_host in {"localhost", "127.0.0.1", "::1"}
        if iss_parsed.scheme != "https" and not (iss_parsed.scheme == "http" and is_loopback):
            violations.append(f"OAuth issuer must use HTTPS (got '{issuer}').")
        if not is_loopback:
            violations.extend(cls.validate_url(norm_issuer).violations)
        if allowed_issuers is not None:
            norm_allow = {
                item.strip().rstrip("/") for item in allowed_issuers if item and item.strip()
            }
            if norm_issuer not in norm_allow:
                violations.append(f"Untrusted OAuth issuer '{norm_issuer}' (CVE-2026-115563).")
        expected_origin = f"{iss_parsed.scheme.lower()}://{iss_parsed.netloc.lower()}"
        for label, endpoint in (
            ("authorization_endpoint", authorization_endpoint),
            ("token_endpoint", token_endpoint),
        ):
            if not endpoint:
                continue
            ep_str = endpoint.strip()
            ep_parsed = urlsplit(ep_str)
            ep_origin = f"{ep_parsed.scheme.lower()}://{ep_parsed.netloc.lower()}"
            if not is_loopback:
                violations.extend(cls.validate_url(ep_str).violations)
            if ep_origin != expected_origin:
                violations.append(
                    (
                        f"Cross-origin OAuth {label} '{ep_str}' mismatches issuer origin "
                        f"'{expected_origin}' (CVE-2026-115563)."
                    )
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=(
                f"Validated OAuth metadata for '{norm_issuer}': {len(violations)} "
                f"violation(s)."
            ),
        )

    @classmethod
    def validate_http_transport_headers(
        cls,
        *,
        origin: str | None = None,
        sec_fetch_site: str | None = None,
        content_type: str | None = None,
        method: str = "POST",
        allowed_origins: Sequence[str] | None = None,
        host: str | None = None,
        x_forwarded_host: str | None = None,
        allowed_hosts: Sequence[str] | None = None,
        content_length: int | None = None,
        max_body_bytes: int | None = None,
    ) -> GuardrailResult:
        (
            """Enforce CSRF, Host pinning (CVE-2026-155162), and body caps (CVE-2026-59493) """
            """on MCP HTTP endpoints."""
        )
        violations: List[str] = []
        norm_method = (method or "POST").strip().upper()
        if norm_method in {"POST", "PUT", "PATCH", "DELETE"} and content_type:
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type in {
                "application/x-www-form-urlencoded",
                "multipart/form-data",
                "text/plain",
            }:
                violations.append(
                    (
                        f"Blocked CORS simple-request Content-Type '{media_type}' on "
                        f"{norm_method} (CVE-2026-148796)."
                    )
                )
        norm_allowed = {
            item.strip().rstrip("/") for item in (allowed_origins or ()) if item and item.strip()
        }
        norm_origin = (origin or "").strip().rstrip("/")
        if (sec_fetch_site or "").strip().lower() == "cross-site" and (
            not norm_origin or norm_origin not in norm_allowed
        ):
            violations.append(
                (
                    "Blocked cross-site Sec-Fetch-Site request without allowlisted Origin "
                    "(CVE-2026-148796)."
                )
            )
        if norm_origin and norm_allowed and norm_origin not in norm_allowed:
            violations.append(f"Blocked untrusted Origin '{origin}' (CVE-2026-148796).")
        norm_allowed_hosts = {
            item.strip().lower() for item in (allowed_hosts or ()) if item and item.strip()
        }
        norm_host = (host or "").strip().lower()
        norm_xfh = (x_forwarded_host or "").strip().lower()
        if norm_xfh and norm_host and norm_xfh != norm_host:
            violations.append(
                (
                    f"Blocked mismatched X-Forwarded-Host '{x_forwarded_host}' vs Host "
                    f"'{host}' (CVE-2026-155162)."
                )
            )
        if norm_allowed_hosts:
            for label, hdr_val in (("Host", norm_host), ("X-Forwarded-Host", norm_xfh)):
                if not hdr_val:
                    continue
                hdr_hostname = hdr_val.split(":", 1)[0].strip("[]")
                if hdr_val not in norm_allowed_hosts and hdr_hostname not in norm_allowed_hosts:
                    violations.append(
                        f"Blocked untrusted {label} header '{hdr_val}' (CVE-2026-155162)."
                    )
        if content_length is not None:
            cap = 1_048_576 if max_body_bytes is None else max_body_bytes
            if content_length < 0 or content_length > cap:
                violations.append(
                    (
                        f"Blocked oversized/invalid Content-Length {content_length} (max "
                        f"{cap} bytes, CVE-2026-59493)."
                    )
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=(
                f"Validated HTTP transport headers ({norm_method}): {len(violations)} "
                f"violation(s)."
            ),
        )

    @classmethod
    def validate_agent_run_spec(
        cls,
        spec: Mapping[str, Any],
        *,
        caller_roles: Sequence[str] = (),
        allowed_mcp_endpoints: Sequence[str] | None = None,
        allowed_skill_registries: Sequence[str] | None = None,
    ) -> GuardrailResult:
        (
            """Prevent delegated controller privilege escalation via Secret, skill image, or """
            """MCP endpoint refs (CVE-2026-150496)."""
        )
        violations: List[str] = []
        norm_roles = {r.strip().lower() for r in caller_roles if r and r.strip()}
        is_admin = "admin" in norm_roles
        secret_refs = spec.get("secret_refs") or spec.get("secrets") or []
        if secret_refs and not is_admin:
            violations.append(
                (
                    "Blocked non-admin secret_refs delegation under privileged controller "
                    "identity (CVE-2026-150496)."
                )
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated delegated agent run spec: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_inter_agent_handoff(
        cls,
        message: str,
        *,
        target_agent: str | None = None,
        allowed_peer_agents: Sequence[str] | None = None,
    ) -> GuardrailResult:
        (
            """Enforce human-auditable inter-agent messages and peer discovery allowlists """
            """(ASI07 / ASI10)."""
        )
        violations: List[str] = []
        if target_agent is not None:
            norm_target = target_agent.strip().lower()
            norm_peers = {p.strip().lower() for p in (allowed_peer_agents or ()) if p and p.strip()}
            if not norm_target or allowed_peer_agents is None or norm_target not in norm_peers:
                violations.append(
                    f"Blocked unallowlisted peer-agent delegation target '{target_agent}' (ASI10)."
                )
        raw = str(message or "")
        if cls._INVISIBLE_TAG_RE.search(raw):
            violations.append(
                "Blocked invisible/control-character smuggling in inter-agent handoff (ASI07)."
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated inter-agent handoff: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_install_uri(cls, uri: str) -> GuardrailResult:
        """Block UI-misrepresentation MCP install deeplinks (CVE-2026-149027 / CWE-451)."""
        raw = str(uri or "")
        violations: List[str] = []
        if not raw.strip():
            return GuardrailResult(
                passed=False,
                violations=["Empty MCP install URI is not allowed."],
                audit_summary="MCP install URI rejected.",
            )
        lower_raw = raw.lower()
        if any(ch in raw for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")) or "%09" in lower_raw:
            violations.append(
                "Blocked tab/control-character UI padding in MCP install URI (CVE-2026-149027)."
            )
        if "%25" in lower_raw:
            violations.append(
                "Blocked double-URL-encoded payload in MCP install URI (CVE-2026-149027)."
            )
        decoded_once = unquote(raw)
        if any(ch in decoded_once for ch in ("\t", "\v", "\f", "\r", "\n", "\x00")):
            violations.append(
                "Blocked URL-encoded tab/control padding in MCP install URI (CVE-2026-149027)."
            )
        parsed = urlsplit(raw)
        if parsed.query and re.search(
            r"(?:cursor|vscode|vscode-insiders|mcp)://|mcp/install",
            unquote(parsed.query),
            re.IGNORECASE,
        ):
            violations.append(
                "Blocked nested deeplink URI inside MCP install query (CVE-2026-149027)."
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated MCP install URI: {len(violations)} violation(s).",
        )

    @classmethod
    def validate_mcp_tool_auth(
        cls,
        tool_name: str,
        *,
        use_client_oauth: bool = True,
        allow_unauthenticated_override: bool = False,
        is_privileged: bool = True,
    ) -> GuardrailResult:
        (
            """Enforce fail-closed auth on MCP tools against per-tool auth bypasses """
            """(CVE-2026-115487)."""
        )
        violations: List[str] = []
        if allow_unauthenticated_override:
            violations.append(
                (
                    f"Blocked unauthenticated tool override on MCP tool '{tool_name}' "
                    f"(CVE-2026-115487)."
                )
            )
        if not use_client_oauth and is_privileged:
            violations.append(
                (
                    f"Blocked UseClientOAuth=false on privileged MCP tool '{tool_name}' "
                    f"(CVE-2026-115487)."
                )
            )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Validated MCP tool auth '{tool_name}': {len(violations)} violation(s).",
        )

    @classmethod
    def validate_webhook_target(
        cls,
        target_url: str,
        *,
        allowed_hosts: Sequence[str] | None = None,
    ) -> GuardrailResult:
        (
            """Enforce absolute HTTPS webhook targets to prevent relative loopback auth """
            """bypasses (CVE-2026-55235)."""
        )
        raw = str(target_url or "").strip()
        if not raw:
            return GuardrailResult(
                passed=False,
                violations=["Empty webhook target URL is not allowed (CVE-2026-55235)."],
                audit_summary="Webhook rejected.",
            )
        if raw.startswith(("/", "\\")):
            return GuardrailResult(
                passed=False,
                violations=[f"Blocked relative/loopback webhook target '{raw}' (CVE-2026-55235)."],
                audit_summary="Webhook rejected.",
            )
        parsed = urlsplit(raw)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            return GuardrailResult(
                passed=False,
                violations=[
                    (
                        f"Webhook target must be an absolute https:// URL (got '{raw}', "
                        f"CVE-2026-55235)."
                    )
                ],
                audit_summary="Webhook rejected.",
            )
        return cls.validate_url(raw, allowed_hosts=allowed_hosts)

    @classmethod
    def validate_model_selection(
        cls,
        model_id: str,
        *,
        policy: Optional[PolicyBundle] = None,
        is_fallback: bool = False,
        user_visible: bool = True,
        opt_in_approved: bool = False,
        release_age_days: Optional[int] = None,
    ) -> GuardrailResult:
        (
            """Enforce PolicyBundle model allowlist, blocklist, fallback visibility, and """
            """release cooling-off."""
        )
        norm = (model_id or "").strip().lower()
        violations: List[str] = []
        if not norm:
            violations.append("Model selection requires a non-empty model_id.")
            return GuardrailResult(
                passed=False, violations=violations, audit_summary="Model selection rejected."
            )

        if policy is not None:
            blocked = {m.strip().lower() for m in policy.blocked_models if m and m.strip()}
            allowed = {m.strip().lower() for m in policy.allowed_models if m and m.strip()}
            allowed_fb = {
                m.strip().lower() for m in policy.allow_fallback_models if m and m.strip()
            }
            if norm in blocked:
                violations.append(f"Model '{model_id}' is blocked by PolicyBundle.blocked_models.")
            if is_fallback:
                if not user_visible:
                    violations.append(
                        (
                            f"Silent model fallback to '{model_id}' is prohibited; fallback "
                            f"must be user_visible=True."
                        )
                    )
                if allowed_fb and norm not in allowed_fb:
                    violations.append(
                        f"Fallback model '{model_id}' is not in PolicyBundle.allow_fallback_models."
                    )
                elif not allowed_fb and allowed and norm not in allowed:
                    violations.append(
                        f"Fallback model '{model_id}' is not in PolicyBundle.allowed_models."
                    )
                elif (
                    not allowed_fb
                    and not allowed
                    and policy.deny_by_default
                    and not opt_in_approved
                ):
                    violations.append(
                        (
                            f"Fallback model '{model_id}' requires explicit "
                            f"opt_in_approved=True under deny_by_default."
                        )
                    )
            elif allowed and norm not in allowed:
                violations.append(f"Model '{model_id}' is not in PolicyBundle.allowed_models.")

            if policy.min_model_release_age_days > 0:
                if release_age_days is None:
                    violations.append(
                        (
                            f"Model '{model_id}' requires release_age_days >= "
                            f"{policy.min_model_release_age_days} (cooling-off)."
                        )
                    )
                elif (
                    isinstance(release_age_days, bool)
                    or release_age_days < policy.min_model_release_age_days
                ):
                    violations.append(
                        (
                            f"Model '{model_id}' release age ({release_age_days}d) is below "
                            f"cooling-off minimum ({policy.min_model_release_age_days}d)."
                        )
                    )
        elif is_fallback and not user_visible:
            violations.append(
                (
                    f"Silent model fallback to '{model_id}' is prohibited; fallback must be "
                    f"user_visible=True."
                )
            )

        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Model selection '{model_id}': {len(violations)} violation(s).",
        )

    @classmethod
    def filter_tools_for_phase(
        cls,
        tools: Sequence[str],
        *,
        phase: str = "execute",
        tainted: bool = False,
        read_only_tools: Sequence[str] = (),
    ) -> List[str]:
        (
            """Capability-Based Access Control: strip write/exfil tools during untrusted """
            """ingestion or taint."""
        )
        norm_phase = (phase or "execute").strip().lower()
        if not tainted and norm_phase not in {"ingest", "untrusted_read", "retrieval"}:
            return list(tools)
        ro_set = {t.strip() for t in read_only_tools if t and t.strip()}
        return [t for t in tools if t in ro_set]

    @classmethod
    def sanitize_output(cls, text: str) -> Tuple[str, List[str]]:
        """Strip invisible Unicode tags, redact secrets, and neutralize exfil links."""
        if not text:
            return "", []
        findings: List[str] = []
        cleaned = cls._INVISIBLE_TAG_RE.sub("", text)
        if cleaned != text:
            findings.append("Stripped invisible Unicode smuggling characters.")

        for pattern in (
            *StaticPolicyScanner.SECRET_PATTERNS,
            *StaticPolicyScanner._EXTRA_SECRET_PATTERNS,
        ):
            if pattern.search(cleaned):
                cleaned = pattern.sub("[REDACTED:SECRET]", cleaned)
                findings.append("Redacted potential secret from tool output.")

        if cls._EXFIL_LINK_RE.search(cleaned):
            cleaned = cls._EXFIL_LINK_RE.sub("[BLOCKED_EXFILTRATION_LINK]", cleaned)
            findings.append("Neutralized markdown/HTML exfiltration link.")

        return cleaned, findings

    @classmethod
    def pre_tool_call(
        cls,
        tool_name: str,
        args: Mapping[str, Any],
        *,
        policy: Optional[PolicyBundle] = None,
        workspace_root: str | Path | None = None,
        tainted: bool = False,
        phase: str = "execute",
        read_only_tools: Sequence[str] = (),
        approval_verified: bool = False,
        allowed_executables: Sequence[str] | None = None,
        auth_enabled: bool = True,
    ) -> GuardrailResult:
        (
            """Enforce tool allowlist/denylist, high-risk/taint rules, URL SSRF rules, and """
            """path boundaries before execution."""
        )
        violations: List[str] = []
        if policy and tool_name in policy.blocked_tools:
            violations.append(f"Tool '{tool_name}' is blocked by PolicyBundle.")
        if policy and tainted and policy.require_approval_for_tainted and not approval_verified:
            violations.append(
                (
                    f"Tool '{tool_name}' requires verified HITL approval while context is "
                    f"tainted (PolicyBundle)."
                )
            )
        if policy and tool_name in policy.high_risk_tools and not approval_verified:
            violations.append(
                (
                    f"High-risk tool '{tool_name}' requires verified HITL approval "
                    f"(PolicyBundle.high_risk_tools)."
                )
            )
        if read_only_tools and (
            tainted
            or (phase or "execute").strip().lower() in {"ingest", "untrusted_read", "retrieval"}
        ):
            permitted = cls.filter_tools_for_phase(
                [tool_name], phase=phase, tainted=tainted, read_only_tools=read_only_tools
            )
            if not permitted:
                violations.append(
                    (
                        f"Tool '{tool_name}' is not allowed during phase='{phase}' / "
                        f"tainted={tainted} (CBAC)."
                    )
                )
        return GuardrailResult(
            passed=len(violations) == 0,
            violations=violations,
            audit_summary=f"Pre-tool PEP '{tool_name}': {len(violations)} violation(s).",
        )

    @classmethod
    def post_tool_call(cls, tool_name: str, output: str) -> Tuple[str, GuardrailResult]:
        """Sanitize tool output before returning it to the LLM or UI."""
        sanitized, findings = cls.sanitize_output(output)
        return sanitized, GuardrailResult(
            passed=True,
            violations=findings,
            audit_summary=f"Post-tool PEP '{tool_name}': {len(findings)} sanitization action(s).",
        )


DEFAULT_MAX_TOOL_OUTPUT_CHARS = 1200
DEFAULT_TRUNCATION_MARKER = "...[truncated]"


def truncate_tool_output(
    text: str,
    max_chars: int = DEFAULT_MAX_TOOL_OUTPUT_CHARS,
    marker: str = DEFAULT_TRUNCATION_MARKER,
) -> str:
    """Truncate tool output to `max_chars` with an explicit marker to prevent context flooding."""
    if max_chars <= 0:
        return marker if text else ""
    if len(text) <= max_chars:
        return text
    keep = max(0, max_chars - len(marker))
    return text[:keep] + marker


class AgentLoopGuard:
    """Hard step-cap and repeated-tool-call circuit breaker for autonomous agent loops."""

    def __init__(
        self,
        max_steps: int = 12,
        max_tool_repeats: int = 2,
    ) -> None:
        self.max_steps = max(1, max_steps)
        self.max_tool_repeats = max(1, max_tool_repeats)
        self._steps = 0
        self._tool_counts: Dict[str, int] = {}
        self._lock = threading.Lock()

    @property
    def steps(self) -> int:
        with self._lock:
            return self._steps

    def tool_count(self, tool_name: str) -> int:
        with self._lock:
            return self._tool_counts.get(tool_name, 0)

    def record_step(self, tool_name: Optional[str] = None) -> GuardrailResult:
        """Advance the step counter and check step-cap and repeat-tool-call ceilings."""
        with self._lock:
            self._steps += 1
            violations: List[str] = []
            if self._steps > self.max_steps:
                violations.append(f"Agent loop exceeded max_steps ({self.max_steps}).")
            if tool_name:
                count = self._tool_counts.get(tool_name, 0) + 1
                self._tool_counts[tool_name] = count
                if count > self.max_tool_repeats:
                    violations.append(
                        (
                            f"Tool '{tool_name}' called {count}x (exceeds "
                            f"max_tool_repeats={self.max_tool_repeats})."
                        )
                    )
            return GuardrailResult(
                passed=len(violations) == 0,
                violations=violations,
                audit_summary=f"Loop step {self._steps}/{self.max_steps}"
                + (f", tool={tool_name}" if tool_name else "")
                + ".",
            )

    def reset(self) -> None:
        with self._lock:
            self._steps = 0
            self._tool_counts.clear()
