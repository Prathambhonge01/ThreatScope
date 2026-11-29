import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models import (
    Alert,
    DetectionRule,
    Incident,
    IncidentEvent,
    SecurityEvent,
)
from .correlation import compute_ip_window_signals
from .detection import evaluate_event_detection
from .enrichment import enrich_ip_intelligence
from .hybrid_detection import fuse_detection_signals
from .logging_config import get_logger

logger = get_logger("threatscope.ingestion")


def build_alert_dedup_key(source_ip: str, rule_name: str) -> str:
    raw = f"{source_ip}|{rule_name.split('(')[0].strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


async def analyze_and_ingest_event(
    db: Session,
    source_ip: str,
    event_type: str,
    username: str = "unknown",
    endpoint: str = "/api/auth/login",
    description: str = "",
    destination_ip: str = "10.0.1.10",
    hostname: str = "",
    source_system: str = "openssh-linux",
    data_origin: str = "imported",
    parse_status: str = "parsed",
    parse_error: str = "",
    idempotency_key: Optional[str] = None,
    raw_payload: Optional[dict[str, Any]] = None,
    event_timestamp: Optional[datetime] = None,
) -> dict[str, Any]:
    """
    Transactional security event ingestion pipeline:
    1. Deduplicate by idempotency_key if provided.
    2. Enrich IP intelligence without committing partial state.
    3. Correlate sliding-window activity and evaluate versioned detection rules.
    4. Persist SecurityEvent, deduplicated Alert, and Incident escalation inside one commit.
    """
    if idempotency_key:
        existing = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.idempotency_key == idempotency_key)
            .first()
        )
        if existing:
            logger.info(
                "Duplicate event skipped via idempotency_key",
                extra={"event_uid": existing.event_uid, "source_ip": existing.source_ip},
            )
            return {
                "event": existing,
                "alert": None,
                "incident": None,
                "intel": None,
                "deduplicated": True,
            }

    now = event_timestamp or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    try:
        intel = await enrich_ip_intelligence(db, source_ip, enrich_external=False, commit=False)
        enabled_rules = {
            r.rule_type: r
            for r in db.query(DetectionRule).filter(DetectionRule.is_enabled.is_(True)).all()
        }
        bf_window = enabled_rules["brute_force"].window_minutes if "brute_force" in enabled_rules else 15
        signals = compute_ip_window_signals(db, source_ip, now, window_minutes=bf_window)

        eval_result = evaluate_event_detection(
            db=db,
            event_type=event_type,
            username=username,
            endpoint=endpoint,
            intel=intel,
            signals=signals,
            enabled_rules=enabled_rules,
        )

        raw = raw_payload if isinstance(raw_payload, dict) else {}
        ml_payload = {
            "timestamp": now,
            "source_ip": source_ip,
            "event_type": event_type,
            "status": eval_result["legacy_status"],
            "status_code": raw.get("status_code"),
            "bytes_transferred": raw.get("bytes_transferred", 0),
            "endpoint": endpoint,
            "raw_log": raw.get("raw_log") or description or "",
            "user_agent": raw.get("user_agent", ""),
            "target_port": raw.get("target_port") or raw.get("destination_port"),
            "is_malicious_feed": 1 if intel.is_malicious else 0,
            "ip_reputation_score": float(intel.reputation_score or 0.0),
            "failed_attempts_window": int(signals.get("recent_failed_logins", 0)),
            "event_count_window": int(signals.get("recent_event_count", 0)),
            "unique_endpoints_window": int(signals.get("distinct_endpoints", 0)),
        }
        hybrid = fuse_detection_signals(db, rule_eval=eval_result, event_payload=ml_payload)

        risk_score = hybrid["fused_risk_score"]
        severity = hybrid["fused_severity"]
        rules_fired = eval_result["rules_fired"]
        rule_triggered = eval_result["rule_triggered"]
        combined_evidence = {
            **eval_result["evidence"],
            "hybrid_assessment": hybrid,
        }
        auto_desc = description or (
            f"{event_type.replace('_', ' ').title()} targeting {endpoint} for user '{username}' "
            f"from {source_ip} ({intel.city}, {intel.country})."
        )

        event = SecurityEvent(
            event_uid=str(uuid.uuid4()),
            idempotency_key=idempotency_key,
            timestamp=now,
            source_ip=source_ip,
            destination_ip=destination_ip,
            hostname=hostname,
            source_system=source_system,
            data_origin=data_origin,
            parse_status=parse_status,
            parse_error=parse_error,
            country=intel.country,
            country_code=intel.country_code,
            city=intel.city,
            latitude=intel.latitude,
            longitude=intel.longitude,
            event_type=event_type,
            username=username,
            endpoint=endpoint,
            severity=severity,
            risk_score=risk_score,
            status=eval_result["legacy_status"],
            detection_status=hybrid["detection_status"],
            response_status=hybrid["response_status"],
            rule_triggered=rule_triggered,
            description=auto_desc,
            detection_evidence=combined_evidence,
            raw_payload=raw_payload or {"sensor": source_system, "velocity_window": signals["recent_event_count"] + 1},
        )
        db.add(event)
        db.flush()

        # Escalate IP reputation cleanly inside the same transaction
        if eval_result["recent_failed"] + 1 >= eval_result["bf_thresh"] and not intel.is_malicious:
            intel.is_malicious = True
            intel.reputation_score = max(intel.reputation_score, 78)
            intel.threat_category = "Observed Brute-Force Attacker"
            intel.abuse_reports = max(intel.abuse_reports, eval_result["recent_failed"] + 1)

        created_alert: Optional[Alert] = None
        created_incident: Optional[Incident] = None

        if risk_score >= 68:
            dedup_key = build_alert_dedup_key(source_ip, rules_fired[0])
            window_cutoff = now - timedelta(minutes=30)
            existing_open_alert = (
                db.query(Alert)
                .filter(
                    Alert.dedup_key == dedup_key,
                    Alert.status == "open",
                    Alert.last_seen_at >= window_cutoff,
                )
                .first()
            )
            if existing_open_alert:
                existing_open_alert.occurrence_count = int(existing_open_alert.occurrence_count or 1) + 1
                existing_open_alert.last_seen_at = now
                if risk_score > existing_open_alert.risk_score:
                    existing_open_alert.risk_score = risk_score
                    existing_open_alert.severity = severity
                    existing_open_alert.title = f"{severity.upper()}: {event_type.replace('_', ' ').title()} from {source_ip}"
                existing_open_alert.event_id = event.id
                created_alert = existing_open_alert
            else:
                created_alert = Alert(
                    title=f"{severity.upper()}: {event_type.replace('_', ' ').title()} from {source_ip}",
                    description=f"{auto_desc} {hybrid['explanation']}",
                    severity=severity,
                    status="open",
                    source_ip=source_ip,
                    event_id=event.id,
                    risk_score=risk_score,
                    rule_name=rules_fired[0],
                    dedup_key=dedup_key,
                    occurrence_count=1,
                    last_seen_at=now,
                    created_at=now,
                )
                db.add(created_alert)
                db.flush()

        if risk_score >= 86:
            open_inc = (
                db.query(Incident)
                .filter(
                    Incident.source_ip == source_ip,
                    Incident.status.in_(["open", "investigating"]),
                )
                .first()
            )
            if open_inc:
                db.add(IncidentEvent(incident_id=open_inc.id, event_id=event.id))
            else:
                inc_num = db.query(Incident).count() + 101
                created_incident = Incident(
                    incident_code=f"INC-{inc_num}",
                    title=f"Automated Escalation: {rules_fired[0]} ({source_ip})",
                    description=(
                        f"ThreatScope Detection Engine escalated critical activity from {source_ip} "
                        f"({intel.country}). {auto_desc}"
                    ),
                    severity=severity,
                    status="open",
                    assignee_name="Alex Rivera",
                    source_ip=source_ip,
                    affected_assets=[a for a in [endpoint, f"user:{username}", hostname or source_system] if a],
                    timeline=[
                        {
                            "ts": now.isoformat(),
                            "actor": "ThreatScope Detection Engine",
                            "message": f"Incident auto-created (Risk Score {risk_score}/100). Rule: {rule_triggered}",
                        }
                    ],
                    created_at=now,
                    updated_at=now,
                )
                db.add(created_incident)
                db.flush()
                db.add(IncidentEvent(incident_id=created_incident.id, event_id=event.id))

        db.commit()
        db.refresh(event)
        db.refresh(intel)
        if created_alert:
            db.refresh(created_alert)
        if created_incident:
            db.refresh(created_incident)

        logger.info(
            "Security event ingested",
            extra={
                "event_uid": event.event_uid,
                "source_ip": event.source_ip,
            },
        )
        return {
            "event": event,
            "alert": created_alert,
            "incident": created_incident,
            "intel": intel,
            "deduplicated": False,
        }
    except IntegrityError:
        db.rollback()
        if idempotency_key:
            existing = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.idempotency_key == idempotency_key)
                .first()
            )
            if existing:
                logger.info(
                    "Concurrent duplicate event resolved via idempotency_key",
                    extra={"event_uid": existing.event_uid, "source_ip": existing.source_ip},
                )
                return {
                    "event": existing,
                    "alert": None,
                    "incident": None,
                    "intel": None,
                    "deduplicated": True,
                }
        raise
    except Exception:
        db.rollback()
        raise

