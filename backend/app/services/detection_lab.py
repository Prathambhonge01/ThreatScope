"""
ThreatScope 3.0 — Isolated Detection Lab Service

Evaluates deterministic detection rules and compatible ML models against curated
synthetic telemetry fixtures or read-only historical event snapshots WITHOUT
writing SecurityEvent, Alert, Incident, IPIntelligence, or MLPredictionLog rows
to the production database.
"""

from __future__ import annotations

import time
from typing import Any

from sqlalchemy.orm import Session

from app.models import DetectionRule, IPIntelligence, SecurityEvent
from app.services.detection import evaluate_event_detection
from app.services.hybrid_detection import fuse_detection_signals

SYNTHETIC_FIXTURE_PACKS: dict[str, dict[str, Any]] = {
    "core_defensive_suite": {
        "id": "core_defensive_suite",
        "name": "Core Defensive Validation Pack",
        "description": "Balanced mix of benign baseline traffic and high-confidence attack patterns for rule + ML regression checks.",
        "data_origin": "synthetic_lab",
        "records": [
            {
                "label": "Benign Healthcheck",
                "source_ip": "198.51.100.10",
                "event_type": "successful_login",
                "username": "deploy_bot",
                "endpoint": "/api/health",
                "source_system": "lab-gateway",
                "reputation_score": 0,
                "is_malicious": False,
                "recent_event_count": 0,
                "recent_failed_logins": 0,
                "distinct_failed_users": 0,
                "expected_malicious": False,
            },
            {
                "label": "Benign Analyst Login",
                "source_ip": "198.51.100.14",
                "event_type": "successful_login",
                "username": "soc_analyst",
                "endpoint": "/api/auth/login",
                "source_system": "lab-iam",
                "reputation_score": 5,
                "is_malicious": False,
                "recent_event_count": 1,
                "recent_failed_logins": 0,
                "distinct_failed_users": 0,
                "expected_malicious": False,
            },
            {
                "label": "SSH Brute-Force Burst",
                "source_ip": "203.0.113.45",
                "event_type": "failed_login",
                "username": "root",
                "endpoint": "ssh://auth-01",
                "source_system": "lab-sshd",
                "reputation_score": 82,
                "is_malicious": True,
                "recent_event_count": 7,
                "recent_failed_logins": 6,
                "distinct_failed_users": 1,
                "expected_malicious": True,
            },
            {
                "label": "Privileged Sudo Escalation",
                "source_ip": "203.0.113.77",
                "event_type": "privilege_escalation",
                "username": "root",
                "endpoint": "sudo://root",
                "source_system": "lab-linux-audit",
                "reputation_score": 78,
                "is_malicious": True,
                "recent_event_count": 3,
                "recent_failed_logins": 1,
                "distinct_failed_users": 1,
                "expected_malicious": True,
            },
            {
                "label": "WAF SQLi Export Probe",
                "source_ip": "192.0.2.88",
                "event_type": "api_abuse",
                "username": "anonymous",
                "endpoint": "/api/v1/export?q=UNION+SELECT+1",
                "source_system": "lab-waf",
                "reputation_score": 88,
                "is_malicious": True,
                "recent_event_count": 5,
                "recent_failed_logins": 0,
                "distinct_failed_users": 0,
                "expected_malicious": True,
            },
            {
                "label": "C2 Malware Callback",
                "source_ip": "192.0.2.199",
                "event_type": "malware_callback",
                "username": "svc-worker",
                "endpoint": "/c2/beacon",
                "source_system": "lab-edr",
                "reputation_score": 92,
                "is_malicious": True,
                "recent_event_count": 4,
                "recent_failed_logins": 0,
                "distinct_failed_users": 0,
                "expected_malicious": True,
            },
        ],
    },
    "auth_and_spray_suite": {
        "id": "auth_and_spray_suite",
        "name": "Authentication & Password Spray Pack",
        "description": "Focuses on distinguishing normal SSO logins from brute-force and multi-account password spraying.",
        "data_origin": "synthetic_lab",
        "records": [
            {
                "label": "Normal SSO Login",
                "source_ip": "198.51.100.22",
                "event_type": "successful_login",
                "username": "alice",
                "endpoint": "/sso/callback",
                "source_system": "lab-idp",
                "reputation_score": 0,
                "is_malicious": False,
                "recent_event_count": 0,
                "recent_failed_logins": 0,
                "distinct_failed_users": 0,
                "expected_malicious": False,
            },
            {
                "label": "Password Spray Across Accounts",
                "source_ip": "203.0.113.120",
                "event_type": "failed_login",
                "username": "admin",
                "endpoint": "/api/auth/login",
                "source_system": "lab-idp",
                "reputation_score": 70,
                "is_malicious": True,
                "recent_event_count": 6,
                "recent_failed_logins": 5,
                "distinct_failed_users": 4,
                "expected_malicious": True,
            },
        ],
    },
}


def list_fixture_packs() -> list[dict[str, Any]]:
    return [
        {
            "id": pack["id"],
            "name": pack["name"],
            "description": pack["description"],
            "data_origin": pack["data_origin"],
            "record_count": len(pack["records"]),
            "records": pack["records"],
        }
        for pack in SYNTHETIC_FIXTURE_PACKS.values()
    ]


def _build_ephemeral_intel(record: dict[str, Any]) -> IPIntelligence:
    """Create an unsaved IPIntelligence object for isolated lab evaluation."""
    rep = int(record.get("reputation_score", 0))
    is_mal = bool(record.get("is_malicious", rep >= 70))
    return IPIntelligence(
        ip_address=str(record.get("source_ip", "198.51.100.1")),
        country="Lab Isolated",
        country_code="LAB",
        city="Synthetic",
        isp="Isolated Test Harness",
        reputation_score=rep,
        is_malicious=is_mal,
        threat_category="Synthetic Malicious" if is_mal else "Clean Baseline",
    )


def run_isolated_lab_evaluation(
    db: Session,
    *,
    pack_id: str | None = "core_defensive_suite",
    custom_records: list[dict[str, Any]] | None = None,
    include_historical_sample: bool = False,
    historical_limit: int = 8,
    risk_threshold: int = 68,
) -> dict[str, Any]:
    """
    Execute an isolated defensive evaluation without writing any telemetry, alerts,
    incidents, or ML prediction logs to the database.
    """
    t0 = time.perf_counter()
    enabled_rules = {
        r.code: r
        for r in db.query(DetectionRule).filter(DetectionRule.is_enabled.is_(True)).all()
    }

    source_records: list[dict[str, Any]] = []
    if custom_records:
        for idx, rec in enumerate(custom_records[:50]):
            item = dict(rec)
            item.setdefault("label", f"Custom Fixture #{idx + 1}")
            item["data_origin"] = "synthetic_lab_custom"
            source_records.append(item)
    elif pack_id and pack_id in SYNTHETIC_FIXTURE_PACKS:
        for rec in SYNTHETIC_FIXTURE_PACKS[pack_id]["records"]:
            item = dict(rec)
            item["data_origin"] = "synthetic_lab"
            source_records.append(item)

    if include_historical_sample:
        hist_rows = (
            db.query(SecurityEvent)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(max(1, min(int(historical_limit), 25)))
            .all()
        )
        for ev in hist_rows:
            source_records.append(
                {
                    "label": f"Historical Event #{ev.id} ({ev.event_type})",
                    "source_ip": ev.source_ip,
                    "event_type": ev.event_type,
                    "username": ev.username,
                    "endpoint": ev.endpoint,
                    "source_system": ev.source_system,
                    "reputation_score": 75 if ev.risk_score >= 70 else 15,
                    "is_malicious": ev.risk_score >= 70,
                    "recent_event_count": 2 if ev.risk_score >= 70 else 0,
                    "recent_failed_logins": 2 if ev.event_type == "failed_login" else 0,
                    "distinct_failed_users": 1,
                    "expected_malicious": ev.severity in ("high", "critical"),
                    "data_origin": "historical_readonly_replay",
                }
            )

    results: list[dict[str, Any]] = []
    tp = fp = tn = fn = 0

    for rec in source_records:
        intel = _build_ephemeral_intel(rec)
        signals = {
            "recent_event_count": int(rec.get("recent_event_count", 0)),
            "recent_failed_logins": int(rec.get("recent_failed_logins", 0)),
            "distinct_failed_users": int(rec.get("distinct_failed_users", 0)),
        }
        rule_eval = evaluate_event_detection(
            db=db,
            event_type=str(rec.get("event_type", "failed_login")),
            username=str(rec.get("username", "anonymous")),
            endpoint=str(rec.get("endpoint", "/")),
            intel=intel,
            signals=signals,
            enabled_rules=enabled_rules,
        )
        hybrid = fuse_detection_signals(
            db,
            rule_eval=rule_eval,
            event_payload={
                "source_ip": rec.get("source_ip", "198.51.100.1"),
                "event_type": rec.get("event_type", "failed_login"),
                "username": rec.get("username", "anonymous"),
                "endpoint": rec.get("endpoint", "/"),
                "source_system": rec.get("source_system", "lab"),
                "ip_reputation": intel.reputation_score,
                "is_malicious_ip": intel.is_malicious,
                "recent_event_count": signals["recent_event_count"],
                "recent_failed_logins": signals["recent_failed_logins"],
                "distinct_failed_users": signals["distinct_failed_users"],
            },
        )

        fused_risk = int(hybrid["fused_risk_score"])
        predicted_malicious = fused_risk >= risk_threshold
        expected_malicious = bool(rec.get("expected_malicious", False))

        if expected_malicious and predicted_malicious:
            outcome = "true_positive"
            tp += 1
        elif not expected_malicious and predicted_malicious:
            outcome = "false_positive"
            fp += 1
        elif not expected_malicious and not predicted_malicious:
            outcome = "true_negative"
            tn += 1
        else:
            outcome = "false_negative"
            fn += 1

        results.append(
            {
                "label": rec.get("label", "Fixture"),
                "data_origin": rec.get("data_origin", "synthetic_lab"),
                "source_ip": rec.get("source_ip"),
                "event_type": rec.get("event_type"),
                "expected_malicious": expected_malicious,
                "predicted_malicious": predicted_malicious,
                "outcome": outcome,
                "rule_risk_score": int(rule_eval["risk_score"]),
                "fused_risk_score": fused_risk,
                "severity": hybrid["fused_severity"],
                "uncertainty": hybrid["uncertainty"],
                "mode": hybrid["mode"],
                "rules_fired": rule_eval["rules_fired"],
                "ml_signal": hybrid["ml_signal"],
                "explanation": hybrid["explanation"],
            }
        )

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) > 0 else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

    return {
        "isolated": True,
        "mutates_production_db": False,
        "pack_id": pack_id if not custom_records else "custom",
        "risk_threshold": risk_threshold,
        "total_evaluated": len(results),
        "elapsed_ms": elapsed_ms,
        "metrics": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "false_positive_rate": fpr,
        },
        "results": results,
    }

