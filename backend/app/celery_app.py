import asyncio
from celery import Celery
from .config import get_settings
from .database import SessionLocal
from .detection import enrich_ip_intelligence

settings = get_settings()

celery_app = Celery(
    "threatscope_worker",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="threatscope.enrich_ip")
def enrich_ip_task(ip_address: str) -> dict:
    """Background Celery task to enrich an IP address via external threat feeds."""
    db = SessionLocal()
    try:
        intel = asyncio.run(enrich_ip_intelligence(db, ip_address, enrich_external=True))
        return {
            "ip_address": intel.ip_address,
            "reputation_score": intel.reputation_score,
            "is_malicious": intel.is_malicious,
            "source": intel.source,
        }
    finally:
        db.close()

