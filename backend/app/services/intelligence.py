from sqlalchemy.orm import Session

from ..models import Alert, IPIntelligence, SecurityEvent
from ..schemas import AlertOut, IPIntelligenceOut, SecurityEventOut
from .enrichment import enrich_ip_intelligence


async def inspect_ip_with_correlations(db: Session, validated_ip: str, enrich_external: bool = True) -> dict:
    intel = await enrich_ip_intelligence(db, validated_ip, enrich_external=enrich_external)
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.source_ip == validated_ip)
        .order_by(SecurityEvent.timestamp.desc())
        .limit(30)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.source_ip == validated_ip)
        .order_by(Alert.created_at.desc())
        .limit(15)
        .all()
    )
    return {
        "intel": IPIntelligenceOut.model_validate(intel).model_dump(),
        "related_events": [SecurityEventOut.model_validate(e).model_dump() for e in events],
        "related_alerts": [AlertOut.model_validate(a).model_dump() for a in alerts],
    }

