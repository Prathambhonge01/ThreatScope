import asyncio
import time
from celery import Celery
from .config import get_settings
from .database import SessionLocal
from .ml.training import train_ml_pipeline
from .services.enrichment import enrich_ip_intelligence, sync_live_threat_feeds
from .services.ingestion import analyze_and_ingest_event
from .services.logging_config import get_logger
from .services.normalization import parse_and_normalize_logs
from .services.retention import apply_retention_policies

settings = get_settings()
logger = get_logger("threatscope.celery")

# Only transient I/O / network errors trigger automatic Celery retries;
# permanent validation/schema/value errors fail immediately without retry loops.
TRANSIENT_ERRORS = (ConnectionError, TimeoutError, OSError)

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
    worker_cancel_long_running_tasks_on_connection_loss=True,
    task_soft_time_limit=240,
    task_time_limit=300,
    broker_connection_retry_on_startup=True,
)


def classify_task_error(exc: Exception) -> str:
    """Classify an exception as transient (retryable) or permanent (non-retryable)."""
    return "transient" if isinstance(exc, TRANSIENT_ERRORS) else "permanent"


@celery_app.task(
    name="threatscope.ping",
)
def worker_ping_task() -> dict:
    return {"status": "ok"}


@celery_app.task(
    name="threatscope.enrich_ip",
    autoretry_for=TRANSIENT_ERRORS,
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
    except Exception as exc:
        logger.warning(
            "Celery enrich_ip failed",
            extra={"error_class": classify_task_error(exc), "ip_address": ip_address},
        )
        raise
    finally:
        db.close()


@celery_app.task(
    name="threatscope.ingest_batch",
    autoretry_for=TRANSIENT_ERRORS,
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def ingest_batch_task(content: str, fmt: str = "auto", source_system: str = "celery-async") -> dict:
    """Asynchronous batch normalization and ingestion job with automatic transient retry."""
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
    name="threatscope.train_ml",
    autoretry_for=TRANSIENT_ERRORS,
    retry_backoff=True,
    retry_kwargs={"max_retries": 2},
)
def train_ml_pipeline_task(created_by: str = "celery-worker", test_ratio: float = 0.25) -> dict:
    """Run ML pipeline training in a Celery worker when Redis/Celery workers are active."""
    db = SessionLocal()
    try:
        trained = train_ml_pipeline(db, created_by=created_by, test_ratio=test_ratio)
        return {"trained_count": len(trained), "model_ids": [m.id for m in trained]}
    finally:
        db.close()


@celery_app.task(
    name="threatscope.sync_feeds",
    autoretry_for=TRANSIENT_ERRORS,
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def sync_feeds_task() -> dict:
    return asyncio.run(sync_live_threat_feeds())


@celery_app.task(
    name="threatscope.apply_retention",
    autoretry_for=TRANSIENT_ERRORS,
    retry_backoff=True,
    retry_kwargs={"max_retries": 2},
)
def apply_retention_task() -> dict:
    db = SessionLocal()
    try:
        return apply_retention_policies(db)
    finally:
        db.close()


_CELERY_HEALTH_TTL_SECONDS = 15.0
_celery_health_cache: tuple[float, str] = (0.0, "unknown")


def get_celery_worker_status(redis_status: str) -> str:
    """Inspect active Celery workers with short TTL caching; never blocks when Redis is offline."""
    global _celery_health_cache
    if redis_status != "connected":
        return "unavailable" if redis_status == "unreachable" else "unknown"

    checked_at, cached = _celery_health_cache
    now = time.monotonic()
    if checked_at and (now - checked_at) < _CELERY_HEALTH_TTL_SECONDS:
        return cached

    status = "unavailable"
    try:
        inspector = celery_app.control.inspect(timeout=0.4)
        ping = inspector.ping() if inspector else None
        status = "healthy" if ping else "unavailable"
    except Exception:
        status = "unavailable"
    _celery_health_cache = (now, status)
    return status
