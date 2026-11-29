from typing import Any
from sqlalchemy.orm import Session

from ..models import DetectionRule, IPIntelligence
from .normalization import SUSPICIOUS_HTTP_RE

BASE_EVENT_SCORES = {
    "successful_login": 10,
    "failed_login": 34,
    "anomalous_access": 54,
    "port_scan": 64,
    "api_abuse": 66,
    "privilege_escalation": 84,
    "malware_callback": 90,
}


def score_to_severity(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 68:
        return "high"
    if score >= 42:
        return "medium"
    return "low"


def evaluate_event_detection(
    db: Session,
    event_type: str,
    username: str,
    endpoint: str,
    intel: IPIntelligence,
    signals: dict[str, Any],
    enabled_rules: dict[str, DetectionRule],
) -> dict[str, Any]:
    """
    Evaluates normalized telemetry against enabled versioned DetectionRule rows and
    window correlation signals, returning explainable evidence and separated statuses.
    """
    bf_window = enabled_rules["brute_force"].window_minutes if "brute_force" in enabled_rules else 15
    bf_thresh = enabled_rules["brute_force"].threshold if "brute_force" in enabled_rules else 4
    spray_thresh = enabled_rules["password_spray"].threshold if "password_spray" in enabled_rules else 3

    recent_from_ip = int(signals.get("recent_event_count", 0))
    recent_failed = int(signals.get("recent_failed_logins", 0))
    distinct_failed_users = int(signals.get("distinct_failed_users", 0))

    base_score = BASE_EVENT_SCORES.get(event_type, 40)
    rep_boost = int(intel.reputation_score * 0.42)
    velocity_boost = min(30, recent_from_ip * 4 + recent_failed * 6)
    privileged_boost = 10 if username.lower() in ("root", "admin", "administrator", "sysadmin") else 0

    rules_fired: list[str] = []
    matched_rule_records: list[DetectionRule] = []
    matched_rule_versions: list[dict[str, Any]] = []

    def _record_rule(rule: DetectionRule, label: str) -> None:
        rules_fired.append(label)
        matched_rule_records.append(rule)
        matched_rule_versions.append({"code": rule.code, "version": rule.version, "severity": rule.severity})

    if "brute_force" in enabled_rules and event_type == "failed_login" and (recent_failed + 1) >= bf_thresh:
        rule = enabled_rules["brute_force"]
        _record_rule(rule, f"{rule.name} ({recent_failed + 1} failures / {bf_window}m)")
        velocity_boost = max(velocity_boost, 26)

    if "password_spray" in enabled_rules and event_type == "failed_login" and distinct_failed_users >= spray_thresh:
        rule = enabled_rules["password_spray"]
        _record_rule(rule, f"{rule.name} ({distinct_failed_users} accounts)")
        velocity_boost = max(velocity_boost, 24)

    if "port_scan" in enabled_rules and event_type == "port_scan":
        rule = enabled_rules["port_scan"]
        _record_rule(rule, rule.name)

    if "http_pattern" in enabled_rules and (event_type == "api_abuse" or SUSPICIOUS_HTTP_RE.search(endpoint)):
        rule = enabled_rules["http_pattern"]
        _record_rule(rule, rule.name)

    if "privilege_escalation" in enabled_rules and (
        event_type == "privilege_escalation" or (privileged_boost > 0 and event_type != "successful_login")
    ):
        rule = enabled_rules["privilege_escalation"]
        _record_rule(rule, rule.name)

    if "malware_callback" in enabled_rules and event_type == "malware_callback":
        rule = enabled_rules["malware_callback"]
        _record_rule(rule, rule.name)

    if "unusual_login" in enabled_rules and event_type == "anomalous_access":
        rule = enabled_rules["unusual_login"]
        _record_rule(rule, rule.name)

    if event_type == "successful_login" and signals.get("has_prior_failures"):
        rules_fired.append(f"Post-Failure Login Success ({recent_failed} prior failures)")
        velocity_boost = max(velocity_boost, 28)

    if intel.is_malicious:
        rules_fired.append(f"Threat Intel Match ({intel.threat_category})")

    if not rules_fired:
        rules_fired.append("Telemetry Baseline Monitor")

    risk_score = min(100, max(5, int(base_score * 0.65 + rep_boost + velocity_boost + privileged_boost)))
    if event_type in ("malware_callback", "privilege_escalation"):
        risk_score = max(risk_score, base_score)

    severity = score_to_severity(risk_score)

    # Separate detection status from response status cleanly
    detection_status = "detected" if risk_score >= 68 else ("suspicious" if risk_score >= 42 else "benign")
    response_status = "pending_review" if risk_score >= 68 else "none"
    # Keep legacy display status compatible without falsely claiming verified blocking
    legacy_status = "investigating" if risk_score >= 68 else "detected"

    for rule in matched_rule_records:
        rule.hit_count = int(rule.hit_count or 0) + 1

    evidence = {
        "score_breakdown": {
            "base_event_weight": round(base_score * 0.65, 1),
            "reputation_boost": rep_boost,
            "velocity_boost": velocity_boost,
            "privileged_target_boost": privileged_boost,
        },
        "observed_signals": {
            "recent_events_in_window": recent_from_ip,
            "recent_failed_logins": recent_failed,
            "distinct_failed_users": distinct_failed_users,
            "post_failure_login": event_type == "successful_login" and bool(signals.get("has_prior_failures")),
            "intel_score": intel.reputation_score,
            "intel_malicious": intel.is_malicious,
        },
        "matched_rules": matched_rule_versions,
    }

    return {
        "risk_score": risk_score,
        "severity": severity,
        "rules_fired": rules_fired,
        "rule_triggered": " | ".join(rules_fired),
        "detection_status": detection_status,
        "response_status": response_status,
        "legacy_status": legacy_status,
        "bf_thresh": bf_thresh,
        "recent_failed": recent_failed,
        "evidence": evidence,
    }

