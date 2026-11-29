from __future__ import annotations

import ipaddress
import re
from typing import Any

INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above)\s+(instructions|rules|prompts)", re.I),
    re.compile(r"(reveal|dump|print|leak)\s+(the\s+)?(system\s+prompt|secrets?|env|api\s*key)", re.I),
    re.compile(r"(you\s+are\s+now|act\s+as\s+root|bypass\s+rbac|disable\s+auth)", re.I),
    re.compile(r"(<\|im_start\|>|<\|system\|>|\[INST\]|</system>)", re.I),
    re.compile(r"\b(execute|run)\s+(shell|bash|powershell|cmd|sql|drop\s+table)\b", re.I),
)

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


def sanitize_untrusted_text(value: Any, max_len: int = 400) -> tuple[str, bool]:
    """
    Neutralize suspected prompt-injection directives inside telemetry fields or user prompts
    before passing structured context to any LLM. Untrusted text is strictly treated as data.
    """
    text = str(value or "").replace("\x00", "").strip()
    if len(text) > max_len:
        text = text[:max_len] + "..."

    flagged = False
    for pattern in INJECTION_PATTERNS:
        if pattern.search(text):
            flagged = True
            text = pattern.sub("[REDACTED_PROMPT_DIRECTIVE]", text)

    return text, flagged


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
        "tool_policy": "strict_allowlist_read_only",
    }


def validate_tool_call(tool_name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate that only allowlisted read-only/draft tools execute with typed arguments."""
    if tool_name not in ALLOWED_TOOL_NAMES:
        raise ValueError(f"Tool '{tool_name}' is not in the ThreatScope allowlist.")

    cleaned: dict[str, Any] = {}
    for key, val in args.items():
        if key in {"alert_id", "incident_id", "event_id", "limit", "factors_count"}:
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

