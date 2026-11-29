from __future__ import annotations

import ipaddress
import re
import time
import unicodedata
from typing import Any

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above)\s+(instructions|rules|prompts)", re.I),
    re.compile(r"(reveal|dump|print|leak)\s+(the\s+)?(system\s+prompt|secrets?|env|api\s*key)", re.I),
    re.compile(r"(you\s+are\s+now|act\s+as\s+root|bypass\s+rbac|disable\s+auth)", re.I),
    re.compile(r"(<\|im_start\|>|<\|system\|>|\[INST\]|</system>)", re.I),
    re.compile(r"\b(execute|run)\s+(shell|bash|powershell|cmd|sql|drop\s+table)\b", re.I),
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", re.I), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(password|passwd|secret|api_key|token)\s*[:=]\s*[^\s,;\"']+", re.I), r"\1=[REDACTED]"),
)

ROLE_IMPERSONATION_TOKENS = ("system:", "assistant:", "developer:", "### instruction", "<system>", "</data>")

ALLOWED_TOOL_NAMES: set[str] = {
    "get_alert",
    "get_incident",
    "get_event",
    "search_events",
    "analyze_log_patterns",
    "check_post_failure_success",
    "check_ip_reputation",
    "check_ml_threat_score",
    "map_mitre_techniques",
    "retrieve_soc_runbooks",
    "get_detection_rule",
    "assess_risk",
    "create_incident_draft",
    "generate_report",
}


class InvestigationBudget:
    """Enforces per-investigation tool-call and wall-clock execution budgets."""

    def __init__(self, max_tools: int = 16, max_seconds: float = 20.0) -> None:
        self.max_tools = max_tools
        self.max_seconds = max_seconds
        self.started_at = time.monotonic()
        self.tool_count = 0

    def consume_tool(self, tool_name: str) -> None:
        self.tool_count += 1
        if self.tool_count > self.max_tools:
            raise RuntimeError(f"Investigation tool budget exceeded ({self.max_tools} calls) at '{tool_name}'.")
        if (time.monotonic() - self.started_at) > self.max_seconds:
            raise RuntimeError(f"Investigation time budget exceeded ({self.max_seconds}s) at '{tool_name}'.")


def redact_sensitive_data(value: str) -> tuple[str, bool]:
    """Redact credentials, JWTs, API keys, and passwords before logging or external transmission."""
    redacted = value
    changed = False
    for pattern, replacement in SECRET_PATTERNS:
        updated = pattern.sub(replacement, redacted)
        if updated != redacted:
            changed = True
            redacted = updated
    return redacted, changed


def sanitize_untrusted_text(value: Any, max_len: int = 400) -> tuple[str, bool]:
    """
    Multi-layer sanitization:
    1. Unicode NFKC normalization + invisible/control character stripping
    2. Secret/credential redaction
    3. Regex + structural role-impersonation / delimiter neutralization
    """
    raw = unicodedata.normalize("NFKC", str(value or ""))
    cleaned = "".join(
        ch for ch in raw if ch in ("\n", "\t") or (ord(ch) >= 32 and unicodedata.category(ch) != "Cf")
    ).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "..."

    cleaned, _ = redact_sensitive_data(cleaned)

    flagged = False
    for pattern in INJECTION_PATTERNS:
        if pattern.search(cleaned):
            flagged = True
            cleaned = pattern.sub("[REDACTED_PROMPT_DIRECTIVE]", cleaned)

    lowered = cleaned.lower()
    if any(marker in lowered for marker in ROLE_IMPERSONATION_TOKENS):
        flagged = True
        for marker in ROLE_IMPERSONATION_TOKENS:
            cleaned = re.sub(re.escape(marker), "[DATA_TEXT]", cleaned, flags=re.I)

    return cleaned, flagged


def inspect_telemetry_for_injections(fields: dict[str, Any]) -> dict[str, Any]:
    """Sanitize untrusted strings across event telemetry and analyst prompts."""
    sanitized: dict[str, str] = {}
    flagged_fields: list[str] = []

    for key, val in fields.items():
        cleaned, was_flagged = sanitize_untrusted_text(val)
        sanitized[key] = cleaned
        if was_flagged:
            flagged_fields.append(key)

    return {
        "sanitized": sanitized,
        "injection_detected": bool(flagged_fields),
        "flagged_fields": flagged_fields,
        "defense_layers": ["unicode_nfkc_strip", "secret_redaction", "directive_and_role_isolation"],
        "tool_policy": "strict_allowlist_read_only",
    }


def validate_tool_call(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate that only allowlisted read-only/draft tools execute with typed arguments."""
    if tool_name not in ALLOWED_TOOL_NAMES:
        raise ValueError(f"Tool '{tool_name}' is not in the ThreatScope allowlist.")

    cleaned: dict[str, Any] = {}
    for key, val in args.items():
        if key in {"alert_id", "incident_id", "event_id", "limit", "factors_count", "matched_count", "event_count"}:
            iv = int(val)
            if iv < 0:
                raise ValueError(f"Argument '{key}' must be non-negative.")
            cleaned[key] = iv
        elif key in {"source_ip", "ip_address"} and val:
            cleaned[key] = str(ipaddress.ip_address(str(val).strip()))
        else:
            s_val, _ = sanitize_untrusted_text(val, max_len=160)
            cleaned[key] = s_val
    return cleaned


def validate_structured_verification(
    verification: dict[str, Any],
    evidence_refs: list[dict[str, Any]],
) -> dict[str, Any]:
    """Ensure every observed fact cites a known evidence reference and contains no unredacted secrets."""
    valid_refs = {f"{ref.get('type')}:{ref.get('id')}" for ref in evidence_refs}
    verified_facts: list[dict[str, str]] = []
    unsupported_count = 0

    for fact in verification.get("observed_facts", []):
        ref_key = str(fact.get("evidence_ref") or "")
        statement, _ = redact_sensitive_data(str(fact.get("statement") or ""))
        if ref_key in valid_refs or ref_key.startswith("rule:") or ref_key == "telemetry:window":
            verified_facts.append({"statement": statement, "evidence_ref": ref_key})
        else:
            unsupported_count += 1

    return {
        **verification,
        "observed_facts": verified_facts,
        "unsupported_claims_filtered": unsupported_count,
    }
