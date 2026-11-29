from __future__ import annotations

import math
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any

import pandas as pd
from sqlalchemy.orm import Session

from ..models import Alert, IPIntelligence, MLPredictionLog, SecurityEvent
from ..services.correlation import compute_ip_window_signals
from ..services.enrichment import is_public_routable_ip
from ..services.normalization import SUSPICIOUS_HTTP_RE

# Strictly pre-detection / input telemetry features.
# Post-detection columns (risk_score, severity, detection_status, response_status, rule_triggered)
# are NEVER included in FEATURE_NAMES to prevent target leakage.
FEATURE_NAMES: list[str] = [
    "hour_of_day",
    "is_weekend",
    "is_public_source_ip",
    "is_malicious_feed",
    "ip_reputation_score",
    "event_type_risk_prior",
    "is_auth_failure_event",
    "is_http_error",
    "status_code_family",
    "bytes_log1p",
    "failed_attempts_window",
    "event_count_window",
    "unique_endpoints_window",
    "has_suspicious_uri_pattern",
    "is_automation_user_agent",
    "is_sensitive_port",
]

EXCLUDED_LEAKAGE_COLUMNS: list[str] = [
    "risk_score",
    "severity",
    "detection_status",
    "response_status",
    "rule_triggered",
    "detection_evidence",
    "data_origin",
]

EVENT_TYPE_PRIORS: dict[str, float] = {
    "malware_callback": 0.92,
    "malware_beacon": 0.90,
    "privilege_escalation": 0.85,
    "data_exfiltration": 0.85,
    "api_abuse": 0.72,
    "brute_force": 0.72,
    "port_scan": 0.65,
    "anomalous_access": 0.58,
    "http_anomaly": 0.55,
    "failed_login": 0.45,
    "auth_failure": 0.45,
    "successful_login": 0.10,
    "auth_success": 0.10,
}

AUTOMATION_UA_MARKERS = (
    "curl",
    "python",
    "sqlmap",
    "nikto",
    "nmap",
    "hydra",
    "gobuster",
    "masscan",
    "zgrab",
    "scanner",
    "bot/",
)

SENSITIVE_PORTS = {22, 23, 3389, 445, 1433, 3306, 5432, 6379, 9200, 27017}

THREAT_EVENT_TYPES = {
    "malware_callback",
    "malware_beacon",
    "privilege_escalation",
    "data_exfiltration",
    "api_abuse",
    "brute_force",
    "port_scan",
    "anomalous_access",
}

AUTH_FAILURE_TYPES = {"failed_login", "auth_failure", "brute_force"}


def _to_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _safe_int(value: Any, default: int | None = None) -> int | None:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def extract_event_features(payload: dict[str, Any]) -> dict[str, float]:
    """Deterministic feature extractor shared identically by training and live inference."""
    ts = _to_utc(payload.get("timestamp"))
    event_type = str(payload.get("event_type") or "anomalous_access").lower()
    action = str(payload.get("action") or payload.get("status") or "detected").lower()
    source_ip = str(payload.get("source_ip") or "")
    status_code = _safe_int(payload.get("status_code"), None)
    bytes_transferred = max(0, _safe_int(payload.get("bytes_transferred"), 0) or 0)
    endpoint = str(payload.get("endpoint") or "")
    raw_log = str(payload.get("raw_log") or "")
    user_agent = str(payload.get("user_agent") or "").lower()
    target_port = _safe_int(payload.get("target_port"), None)

    is_auth_fail = (
        1.0
        if (event_type in AUTH_FAILURE_TYPES or action in {"blocked", "deny", "denied", "failed"})
        else 0.0
    )
    is_http_err = 1.0 if (status_code is not None and status_code >= 400) else 0.0
    status_family = float(status_code // 100) if (status_code is not None and status_code > 0) else 0.0
    has_suspicious_uri = 1.0 if bool(SUSPICIOUS_HTTP_RE.search(endpoint) or SUSPICIOUS_HTTP_RE.search(raw_log)) else 0.0
    is_auto_ua = 1.0 if any(marker in user_agent for marker in AUTOMATION_UA_MARKERS) else 0.0
    is_sens_port = 1.0 if (target_port is not None and target_port in SENSITIVE_PORTS) else 0.0

    return {
        "hour_of_day": float(ts.hour),
        "is_weekend": 1.0 if ts.weekday() >= 5 else 0.0,
        "is_public_source_ip": 1.0 if is_public_routable_ip(source_ip) else 0.0,
        "is_malicious_feed": 1.0 if bool(payload.get("is_malicious_feed")) else 0.0,
        "ip_reputation_score": float(payload.get("ip_reputation_score") or 0.0),
        "event_type_risk_prior": float(EVENT_TYPE_PRIORS.get(event_type, 0.30)),
        "is_auth_failure_event": is_auth_fail,
        "is_http_error": is_http_err,
        "status_code_family": status_family,
        "bytes_log1p": float(math.log1p(bytes_transferred)),
        "failed_attempts_window": float(max(0, _safe_int(payload.get("failed_attempts_window"), 0) or 0)),
        "event_count_window": float(max(0, _safe_int(payload.get("event_count_window"), 0) or 0)),
        "unique_endpoints_window": float(max(0, _safe_int(payload.get("unique_endpoints_window"), 0) or 0)),
        "has_suspicious_uri_pattern": has_suspicious_uri,
        "is_automation_user_agent": is_auto_ua,
        "is_sensitive_port": is_sens_port,
    }


def _event_payload_dict(
    ev: SecurityEvent,
    ip_intel: IPIntelligence | None,
    failed_window: int,
    event_count_window: int,
    unique_endpoints_window: int,
) -> dict[str, Any]:
    raw = ev.raw_payload if isinstance(ev.raw_payload, dict) else {}
    return {
        "timestamp": ev.timestamp,
        "source_ip": ev.source_ip,
        "event_type": ev.event_type,
        "status": ev.status,
        "status_code": raw.get("status_code"),
        "bytes_transferred": raw.get("bytes_transferred", 0),
        "endpoint": ev.endpoint,
        "raw_log": raw.get("raw_log") or ev.description or "",
        "user_agent": raw.get("user_agent", ""),
        "target_port": raw.get("target_port") or raw.get("destination_port"),
        "is_malicious_feed": 1 if (ip_intel and ip_intel.is_malicious) else 0,
        "ip_reputation_score": float(ip_intel.reputation_score) if ip_intel else 0.0,
        "failed_attempts_window": failed_window,
        "event_count_window": event_count_window,
        "unique_endpoints_window": unique_endpoints_window,
    }


def build_feature_row_from_event(db: Session, event: SecurityEvent) -> dict[str, float]:
    """Build exact inference feature vector for a stored SecurityEvent using DB context."""
    ip_intel = db.query(IPIntelligence).filter(IPIntelligence.ip_address == event.source_ip).first()
    window = compute_ip_window_signals(db, event.source_ip, event.timestamp, window_minutes=15)
    payload = _event_payload_dict(
        event,
        ip_intel,
        failed_window=int(window["recent_failed_logins"]),
        event_count_window=int(window["recent_event_count"]),
        unique_endpoints_window=int(window["distinct_endpoints"]),
    )
    return extract_event_features(payload)


def build_training_dataset(db: Session) -> tuple[pd.DataFrame, pd.Series, pd.Series, dict[str, Any]]:
    """
    Build a leak-free, chronologically ordered training dataset from SecurityEvent telemetry.
    Labels prioritize analyst ML feedback, then verified alert dispositions, then objective telemetry criteria.
    """
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc()).all()
    intel_rows = db.query(IPIntelligence).all()
    intel_map = {row.ip_address: row for row in intel_rows}

    feedback_rows = (
        db.query(MLPredictionLog)
        .filter(MLPredictionLog.event_id.isnot(None), MLPredictionLog.analyst_feedback.isnot(None))
        .order_by(MLPredictionLog.feedback_at.asc(), MLPredictionLog.id.asc())
        .all()
    )
    feedback_label_by_event: dict[int, int] = {}
    for row in feedback_rows:
        if row.event_id is None:
            continue
        if row.analyst_feedback in {"true_positive", "false_negative"}:
            feedback_label_by_event[row.event_id] = 1
        elif row.analyst_feedback in {"false_positive", "true_negative"}:
            feedback_label_by_event[row.event_id] = 0

    alerts = db.query(Alert).order_by(Alert.id.asc()).all()
    alert_label_by_event: dict[int, int] = {}
    for alert in alerts:
        if alert.event_id is None:
            continue
        if alert.status == "false_positive":
            alert_label_by_event[alert.event_id] = 0
        elif alert.status in {"escalated", "contained", "resolved"}:
            alert_label_by_event[alert.event_id] = 1

    # Rolling 15-minute window history per source_ip to avoid O(N^2) DB queries during training
    ip_history: dict[str, deque[tuple[datetime, str, str, str]]] = defaultdict(deque)
    rows: list[dict[str, float]] = []
    labels: list[int] = []
    timestamps: list[datetime] = []
    label_sources: dict[str, int] = defaultdict(int)

    for ev in events:
        ts = _to_utc(ev.timestamp)
        cutoff = ts - timedelta(minutes=15)
        dq = ip_history[ev.source_ip]
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        dq.append((ts, ev.event_type, ev.status, ev.endpoint))

        failed_window = sum(
            1
            for _, etype, act, _ in dq
            if etype in AUTH_FAILURE_TYPES or act in {"blocked", "deny", "denied", "failed"}
        )
        event_count_window = len(dq)
        unique_endpoints_window = len({ep for _, _, _, ep in dq if ep})

        ip_intel = intel_map.get(ev.source_ip)
        is_malicious_feed = 1 if (ip_intel and ip_intel.is_malicious) else 0

        feat = extract_event_features(
            _event_payload_dict(
                ev,
                ip_intel,
                failed_window=failed_window,
                event_count_window=event_count_window,
                unique_endpoints_window=unique_endpoints_window,
            )
        )

        if ev.id in feedback_label_by_event:
            label = feedback_label_by_event[ev.id]
            label_sources["analyst_feedback"] += 1
        elif ev.id in alert_label_by_event:
            label = alert_label_by_event[ev.id]
            label_sources["alert_disposition"] += 1
        else:
            is_threat = (
                ev.event_type in THREAT_EVENT_TYPES
                or feat["has_suspicious_uri_pattern"] >= 1.0
                or failed_window >= 4
                or (is_malicious_feed == 1 and feat["is_auth_failure_event"] >= 1.0)
            )
            label = 1 if is_threat else 0
            label_sources["telemetry_ground_truth"] += 1

        rows.append(feat)
        labels.append(label)
        timestamps.append(ts)

    X_df = pd.DataFrame(rows, columns=FEATURE_NAMES) if rows else pd.DataFrame(columns=FEATURE_NAMES)
    y_series = pd.Series(labels, dtype="int64", name="is_threat")
    ts_series = pd.Series(timestamps, name="timestamp")

    meta = {
        "total_events": len(rows),
        "positive_count": int(sum(labels)),
        "negative_count": int(len(labels) - sum(labels)),
        "label_sources": dict(label_sources),
        "excluded_leakage_columns": EXCLUDED_LEAKAGE_COLUMNS,
        "feature_count": len(FEATURE_NAMES),
    }
    return X_df, y_series, ts_series, meta
