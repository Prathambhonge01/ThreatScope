from datetime import datetime, timedelta
from typing import Any
from sqlalchemy.orm import Session

from ..models import SecurityEvent


def compute_ip_window_signals(
    db: Session,
    source_ip: str,
    reference_time: datetime,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Computes sliding-window behavioral correlation signals for a source IP."""
    window_start = reference_time - timedelta(minutes=window_minutes)
    recent_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.timestamp >= window_start,
        )
        .order_by(SecurityEvent.timestamp.desc())
        .all()
    )
    recent_failed = sum(1 for e in recent_events if e.event_type == "failed_login")
    distinct_failed_users = {
        e.username for e in recent_events if e.event_type == "failed_login" and e.username
    }
    distinct_endpoints = {e.endpoint for e in recent_events if e.endpoint}
    has_prior_failures = recent_failed > 0
    return {
        "window_minutes": window_minutes,
        "recent_event_count": len(recent_events),
        "recent_failed_logins": recent_failed,
        "distinct_failed_users": len(distinct_failed_users),
        "distinct_endpoints": len(distinct_endpoints),
        "has_prior_failures": has_prior_failures,
        "recent_events": recent_events,
    }

