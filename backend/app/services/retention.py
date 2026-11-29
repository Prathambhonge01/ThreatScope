from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from ..models import Alert, AuditLog, DataRetentionPolicy, IncidentEvent, SecurityEvent

DEFAULT_RETENTION_POLICIES = [
    {"resource_type": "security_events", "retain_days": 90, "is_enabled": True},
    {"resource_type": "alerts", "retain_days": 180, "is_enabled": True},
    {"resource_type": "audit_logs", "retain_days": 365, "is_enabled": True},
]


def seed_retention_policies(db: Session) -> None:
    if db.query(DataRetentionPolicy).count() > 0:
        return
    now = datetime.now(timezone.utc)
    for item in DEFAULT_RETENTION_POLICIES:
        db.add(DataRetentionPolicy(**item, updated_at=now))
    db.commit()


def apply_retention_policies(db: Session) -> dict[str, int]:
    """Prunes expired non-incident records according to active DataRetentionPolicy rules."""
    now = datetime.now(timezone.utc)
    deleted: dict[str, int] = {"security_events": 0, "alerts": 0, "audit_logs": 0}
    policies = {p.resource_type: p for p in db.query(DataRetentionPolicy).all()}

    ev_pol = policies.get("security_events")
    if ev_pol and ev_pol.is_enabled:
        cutoff = now - timedelta(days=max(1, ev_pol.retain_days))
        linked_ids = [r[0] for r in db.query(IncidentEvent.event_id).all()]
        q = db.query(SecurityEvent).filter(SecurityEvent.timestamp < cutoff)
        if linked_ids:
            q = q.filter(~SecurityEvent.id.in_(linked_ids))
        deleted["security_events"] = q.delete(synchronize_session=False)
        ev_pol.last_applied_at = now

    al_pol = policies.get("alerts")
    if al_pol and al_pol.is_enabled:
        cutoff = now - timedelta(days=max(1, al_pol.retain_days))
        deleted["alerts"] = (
            db.query(Alert)
            .filter(Alert.status == "resolved", Alert.created_at < cutoff)
            .delete(synchronize_session=False)
        )
        al_pol.last_applied_at = now

    au_pol = policies.get("audit_logs")
    if au_pol and au_pol.is_enabled:
        cutoff = now - timedelta(days=max(1, au_pol.retain_days))
        deleted["audit_logs"] = (
            db.query(AuditLog)
            .filter(AuditLog.created_at < cutoff)
            .delete(synchronize_session=False)
        )
        au_pol.last_applied_at = now

    db.commit()
    return deleted

