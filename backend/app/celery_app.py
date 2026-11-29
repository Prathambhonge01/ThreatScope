import asyncio
from celery import Celery
from .config import get_settings
from .database import SessionLocal
from .services.enrichment import enrich_ip_intelligence, sync_live_threat_feeds
from .services.ingestion import analyze_and_ingest_event
from .services.normalization import parse_and_normalize_logs
from .services.retention import apply_retention_policies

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
    task_acks_late=True,
    task_reject_on_worker_lost=True,
)


@celery_app.task(
    name="threatscope.enrich_ip",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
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


@celery_app.task(
    name="threatscope.ingest_batch",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def ingest_batch_task(content: str, fmt: str = "auto", source_system: str = "celery-async") -> dict:
    """Asynchronous batch normalization and ingestion job with automatic retry."""
    db = SessionLocal()
    try:
        rows = parse_and_normalize_logs(content, fmt=fmt, source_system=source_system, data_origin="imported")
        processed = 0
        deduplicated = 0
        for row in rows:
            res = asyncio.run(
                analyze_and_ingest_event(
                    db=db,
                    source_ip=row["source_ip"],
                    destination_ip=row["destination_ip"],
                    hostname=row["hostname"],
                    source_system=row["source_system"],
                    data_origin=row["data_origin"],
                    parse_status=row["parse_status"],
                    parse_error=row["parse_error"],
                    idempotency_key=f"batch:{row['fingerprint']}",
                    event_type=row["event_type"],
                    username=row["username"],
                    endpoint=row["endpoint"],
                    description=row["description"],
                    raw_payload=row["raw_payload"],
                    event_timestamp=row["event_timestamp"],
                )
            )
            processed += 1
            if res.get("deduplicated"):
                deduplicated += 1
        return {"processed": processed, "deduplicated": deduplicated}
    finally:
        db.close()


@celery_app.task(
    name="threatscope.sync_feeds",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def sync_feeds_task() -> dict:
    return asyncio.run(sync_live_threat_feeds())


@celery_app.task(name="threatscope.apply_retention")
def apply_retention_task() -> dict:
    db = SessionLocal()
    try:
        return apply_retention_policies(db)
    finally:
        db.close()
