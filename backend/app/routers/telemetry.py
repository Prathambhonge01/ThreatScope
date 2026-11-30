import ipaddress
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, func, text
from sqlalchemy.orm import Session

from ..auth import get_current_user, rate_limit, record_audit, require_analyst
from ..celery_app import get_celery_worker_status
from ..config import get_settings
from ..database import get_db
from ..models import Alert, AgentRun, DataRetentionPolicy, DetectionRule, IPIntelligence, Incident, MLModelVersion, MLTrainingJob, SecurityEvent, User
from ..schemas import (
    AgentRunOut,
    AlertOut,
    EventIngestRequest,
    IPIntelligenceOut,
    IPLookupRequest,
    IncidentOut,
    LogImportRequest,
    SecurityEventOut,
)
from ..seed import ingest_real_dataset_batch
from ..services.enrichment import sync_live_threat_feeds
from ..services.ingestion import analyze_and_ingest_event
from ..services.intelligence import inspect_ip_with_correlations
from ..services.normalization import parse_and_normalize_logs
from ..ws import ws_manager

router = APIRouter(tags=["Dashboard, Events & Threat Intel"])
settings = get_settings()


@router.get("/api/dashboard/overview")
def dashboard_overview(
    hours: int = Query(default=24, ge=1, le=168),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)

    event_counts = db.query(
        func.count(SecurityEvent.id),
        func.sum(case((SecurityEvent.severity == "critical", 1), else_=0)),
        func.sum(case((SecurityEvent.severity.in_(["critical", "high"]), 1), else_=0)),
        func.sum(case((SecurityEvent.event_type == "failed_login", 1), else_=0)),
        func.sum(
            case(
                (
                    (SecurityEvent.response_status == "verified_blocked")
                    | (SecurityEvent.status == "blocked"),
                    1,
                ),
                else_=0,
            )
        ),
    ).one()
    total_events = int(event_counts[0] or 0)
    critical_events = int(event_counts[1] or 0)
    critical_high_count = int(event_counts[2] or 0)
    failed_logins_count = int(event_counts[3] or 0)
    blocked_events_count = int(event_counts[4] or 0)
    suspicious_ips_count = (
        db.query(IPIntelligence)
        .filter(IPIntelligence.is_malicious.is_(True))
        .count()
    )
    open_alerts_count = db.query(Alert).filter(Alert.status == "open").count()
    active_incidents_count = (
        db.query(Incident)
        .filter(Incident.status.in_(["open", "investigating"]))
        .count()
    )

    avg_risk_row = db.query(func.avg(SecurityEvent.risk_score)).scalar()
    avg_risk = float(avg_risk_row or 35.0)
    posture_score = max(18, min(98, int(100 - (avg_risk * 0.42) - (open_alerts_count * 1.2))))

    window_events = (
        db.query(SecurityEvent.timestamp, SecurityEvent.severity)
        .filter(SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.asc())
        .all()
    )

    buckets: dict[str, dict[str, int]] = {}
    for offset in range(min(hours, 24), -1, -1):
        slot = (now - timedelta(hours=offset)).strftime("%H:00")
        buckets[slot] = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}

    for ev in window_events:
        ts = ev.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        label = ts.strftime("%H:00")
        if label not in buckets:
            buckets[label] = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
        buckets[label]["total"] += 1
        if ev.severity in buckets[label]:
            buckets[label][ev.severity] += 1

    timeline = [{"time": k, **v} for k, v in buckets.items()]

    sev_rows = (
        db.query(SecurityEvent.severity, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.severity)
        .all()
    )
    severity_breakdown = [{"severity": sev, "count": cnt} for sev, cnt in sev_rows]

    type_rows = (
        db.query(SecurityEvent.event_type, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.event_type)
        .order_by(func.count(SecurityEvent.id).desc())
        .all()
    )
    attack_vectors = [
        {"type": etype.replace("_", " ").title(), "raw_type": etype, "count": cnt}
        for etype, cnt in type_rows
    ]

    rules = db.query(DetectionRule).all()
    all_recent = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(400).all()
    detection_summary = []
    for r in rules:
        hits = sum(1 for ev in all_recent if r.name.lower() in ev.rule_triggered.lower())
        detection_summary.append({
            "code": r.code,
            "name": r.name,
            "severity": r.severity,
            "is_enabled": r.is_enabled,
            "hits": hits,
        })

    geo_map: dict[str, dict] = defaultdict(
        lambda: {"country": "", "country_code": "", "count": 0, "critical": 0, "lat": 0.0, "lon": 0.0, "max_risk": 0}
    )
    for ev in all_recent:
        entry = geo_map[ev.country_code]
        entry["country"] = ev.country
        entry["country_code"] = ev.country_code
        entry["count"] += 1
        if ev.severity in ("critical", "high"):
            entry["critical"] += 1
        entry["lat"] = ev.latitude
        entry["lon"] = ev.longitude
        entry["max_risk"] = max(entry["max_risk"], ev.risk_score)

    geo_threats = sorted(geo_map.values(), key=lambda x: x["count"], reverse=True)
    recent_incidents = db.query(Incident).order_by(Incident.updated_at.desc()).limit(5).all()
    recent_events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(12).all()
    recent_agent_runs = db.query(AgentRun).order_by(AgentRun.created_at.desc()).limit(5).all()
    top_malicious_ips = (
        db.query(IPIntelligence)
        .filter(IPIntelligence.is_malicious.is_(True))
        .order_by(IPIntelligence.reputation_score.desc())
        .limit(6)
        .all()
    )

    distinct_hosts = {
        row[0]
        for row in db.query(SecurityEvent.hostname).distinct().all()
        if row[0]
    }
    distinct_systems = {
        row[0]
        for row in db.query(SecurityEvent.source_system).distinct().all()
        if row[0]
    }
    distinct_dests = {
        row[0]
        for row in db.query(SecurityEvent.destination_ip).distinct().all()
        if row[0]
    }
    monitored_assets_count = len(distinct_hosts | distinct_systems | distinct_dests)
    active_collectors_count = len(distinct_systems)
    ai_total_runs = db.query(AgentRun).count()
    ai_pending_runs = db.query(AgentRun).filter(AgentRun.status == "needs_review").count()
    suspicious_activity_count = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.detection_status.in_(["suspicious", "detected"]))
        .count()
    )

    inc_status_rows = (
        db.query(Incident.status, func.count(Incident.id))
        .group_by(Incident.status)
        .all()
    )
    incident_status_breakdown = [
        {"status": st, "count": cnt} for st, cnt in inc_status_rows
    ]

    last_event_ts = recent_events[0].timestamp.isoformat() if recent_events else None

    return {
        "environment": settings.ENVIRONMENT,
        "ingestion_health": {
            "status": "operational",
            "last_event_at": last_event_ts,
            "enabled_rules": sum(1 for r in rules if r.is_enabled),
            "total_rules": len(rules),
        },
        "kpis": {
            "total_events": total_events,
            "critical_events": critical_events,
            "critical_high_threats": critical_high_count,
            "suspicious_ips": suspicious_ips_count,
            "failed_logins": failed_logins_count,
            "open_alerts": open_alerts_count,
            "active_incidents": active_incidents_count,
            "blocked_events": blocked_events_count,
            "posture_score": posture_score,
            "suspicious_activity": suspicious_activity_count,
            "monitored_assets": monitored_assets_count,
            "active_collectors": active_collectors_count,
            "ai_investigations": ai_total_runs,
            "ai_pending_review": ai_pending_runs,
        },
        "timeline": timeline,
        "severity_breakdown": severity_breakdown,
        "attack_vectors": attack_vectors,
        "incident_status_breakdown": incident_status_breakdown,
        "detection_summary": detection_summary,
        "geo_threats": geo_threats,
        "recent_incidents": [IncidentOut.model_validate(i).model_dump() for i in recent_incidents],
        "recent_events": [SecurityEventOut.model_validate(e).model_dump() for e in recent_events],
        "recent_agent_runs": [AgentRunOut.model_validate(r).model_dump() for r in recent_agent_runs],
        "top_malicious_ips": [IPIntelligenceOut.model_validate(ip).model_dump() for ip in top_malicious_ips],
    }


def _apply_event_filters(
    q,
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_system: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    hostname: Optional[str] = None,
    username: Optional[str] = None,
    data_origin: Optional[str] = None,
    search: Optional[str] = None,
):
    if severity and severity != "all":
        q = q.filter(SecurityEvent.severity == severity)
    if event_type and event_type != "all":
        q = q.filter(SecurityEvent.event_type == event_type)
    if source_system and source_system != "all":
        q = q.filter(SecurityEvent.source_system == source_system)
    if data_origin and data_origin != "all":
        q = q.filter(SecurityEvent.data_origin == data_origin)
    if source_ip:
        q = q.filter(SecurityEvent.source_ip.contains(source_ip.strip()))
    if destination_ip:
        q = q.filter(SecurityEvent.destination_ip.contains(destination_ip.strip()))
    if hostname:
        q = q.filter(SecurityEvent.hostname.ilike(f"%{hostname.strip()}%"))
    if username:
        q = q.filter(SecurityEvent.username.ilike(f"%{username.strip()}%"))
    if search:
        term = f"%{search.strip()}%"
        q = q.filter(
            SecurityEvent.source_ip.ilike(term)
            | SecurityEvent.destination_ip.ilike(term)
            | SecurityEvent.hostname.ilike(term)
            | SecurityEvent.username.ilike(term)
            | SecurityEvent.endpoint.ilike(term)
            | SecurityEvent.rule_triggered.ilike(term)
            | SecurityEvent.country.ilike(term)
            | SecurityEvent.source_system.ilike(term)
        )
    return q


@router.get("/api/events", response_model=list[SecurityEventOut])
def list_events(
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_system: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    hostname: Optional[str] = None,
    username: Optional[str] = None,
    data_origin: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = _apply_event_filters(
        db.query(SecurityEvent),
        severity=severity,
        event_type=event_type,
        source_system=source_system,
        source_ip=source_ip,
        destination_ip=destination_ip,
        hostname=hostname,
        username=username,
        data_origin=data_origin,
        search=search,
    )
    return q.order_by(SecurityEvent.timestamp.desc()).limit(limit).all()


@router.get("/api/events/paginated")
def list_events_paginated(
    severity: Optional[str] = None,
    event_type: Optional[str] = None,
    source_system: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    hostname: Optional[str] = None,
    username: Optional[str] = None,
    data_origin: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=5, le=100),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = _apply_event_filters(
        db.query(SecurityEvent),
        severity=severity,
        event_type=event_type,
        source_system=source_system,
        source_ip=source_ip,
        destination_ip=destination_ip,
        hostname=hostname,
        username=username,
        data_origin=data_origin,
        search=search,
    )
    total = q.count()
    total_pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    rows = q.order_by(SecurityEvent.timestamp.desc()).offset(offset).limit(page_size).all()
    return {
        "items": [SecurityEventOut.model_validate(e).model_dump() for e in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


@router.get("/api/search")
def global_soc_search(
    q: str = Query(min_length=1, max_length=128),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Searches across normalized events, alerts, incidents, and IP intelligence."""
    term = f"%{q.strip()}%"
    events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.source_ip.ilike(term)
            | SecurityEvent.username.ilike(term)
            | SecurityEvent.endpoint.ilike(term)
            | SecurityEvent.rule_triggered.ilike(term)
        )
        .order_by(SecurityEvent.timestamp.desc())
        .limit(5)
        .all()
    )
    alerts = (
        db.query(Alert)
        .filter(Alert.title.ilike(term) | Alert.source_ip.ilike(term))
        .order_by(Alert.created_at.desc())
        .limit(4)
        .all()
    )
    incidents = (
        db.query(Incident)
        .filter(
            Incident.title.ilike(term)
            | Incident.incident_code.ilike(term)
            | Incident.source_ip.ilike(term)
        )
        .order_by(Incident.updated_at.desc())
        .limit(4)
        .all()
    )
    ips = (
        db.query(IPIntelligence)
        .filter(IPIntelligence.ip_address.ilike(term) | IPIntelligence.country.ilike(term))
        .order_by(IPIntelligence.reputation_score.desc())
        .limit(4)
        .all()
    )
    return {
        "events": [SecurityEventOut.model_validate(e).model_dump() for e in events],
        "alerts": [AlertOut.model_validate(a).model_dump() for a in alerts],
        "incidents": [IncidentOut.model_validate(i).model_dump() for i in incidents],
        "ips": [IPIntelligenceOut.model_validate(ip).model_dump() for ip in ips],
    }


@router.post(
    "/api/events/ingest",
    dependencies=[Depends(rate_limit("event_ingest", max_requests=60, window_seconds=60))],
)
async def ingest_event(
    payload: EventIngestRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    result = await analyze_and_ingest_event(
        db=db,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        hostname=payload.hostname,
        source_system=payload.source_system,
        data_origin=payload.data_origin,
        idempotency_key=payload.idempotency_key,
        event_type=payload.event_type,
        username=payload.username,
        endpoint=payload.endpoint,
        description=payload.description,
        raw_payload=payload.raw_payload,
    )
    ev_data = SecurityEventOut.model_validate(result["event"]).model_dump()
    if not result.get("deduplicated"):
        await ws_manager.broadcast("security_event", ev_data)

    alert_data = None
    if result["alert"]:
        alert_data = AlertOut.model_validate(result["alert"]).model_dump()
        await ws_manager.broadcast("alert", alert_data)

    incident_data = None
    if result["incident"]:
        incident_data = IncidentOut.model_validate(result["incident"]).model_dump()
        await ws_manager.broadcast("incident", incident_data)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="EVENT_INGEST_DEDUP" if result.get("deduplicated") else "EVENT_INGEST",
        resource_type="security_event",
        resource_id=result["event"].event_uid,
        details=f"Ingested {payload.event_type} from {payload.source_ip} (score={result['event'].risk_score}, deduplicated={result.get('deduplicated', False)}).",
        request=request,
    )

    return {
        "event": ev_data,
        "alert": alert_data,
        "incident": incident_data,
        "deduplicated": bool(result.get("deduplicated", False)),
    }


@router.post(
    "/api/events/import",
    dependencies=[Depends(rate_limit("log_import", max_requests=15, window_seconds=60))],
)
async def import_logs(
    payload: LogImportRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    if len(payload.content.encode("utf-8")) > settings.MAX_IMPORT_BYTES:
        raise HTTPException(status_code=413, detail="Import payload exceeds 5 MB limit.")

    t0 = time.time()
    normalized_rows = parse_and_normalize_logs(
        payload.content,
        fmt=payload.format,
        source_system=payload.source_system,
        data_origin=payload.data_origin,
    )
    if not normalized_rows:
        raise HTTPException(
            status_code=400,
            detail="No valid log records detected. Provide CSV, JSON, Linux sshd/PAM syslog, or Nginx access logs.",
        )

    ingested_events: list[dict] = []
    alerts_count = 0
    incidents_count = 0
    partial_count = 0

    for row in normalized_rows:
        if row.get("parse_status") != "parsed":
            partial_count += 1
        res = await analyze_and_ingest_event(
            db=db,
            source_ip=row["source_ip"],
            destination_ip=row["destination_ip"],
            hostname=row.get("hostname", ""),
            source_system=row["source_system"],
            data_origin=row.get("data_origin", payload.data_origin),
            parse_status=row.get("parse_status", "parsed"),
            parse_error=row.get("parse_error", ""),
            event_type=row["event_type"],
            username=row["username"],
            endpoint=row["endpoint"],
            description=row["description"],
            raw_payload=row["raw_payload"],
            event_timestamp=row.get("event_timestamp"),
        )
        ev_data = SecurityEventOut.model_validate(res["event"]).model_dump()
        ingested_events.append(ev_data)
        if res["alert"]:
            alerts_count += 1
            await ws_manager.broadcast("alert", AlertOut.model_validate(res["alert"]).model_dump())
        if res["incident"]:
            incidents_count += 1
            await ws_manager.broadcast("incident", IncidentOut.model_validate(res["incident"]).model_dump())

    if ingested_events:
        await ws_manager.broadcast("security_event", ingested_events[-1])

    latency_ms = round((time.time() - t0) * 1000, 2)
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="LOGS_IMPORT",
        resource_type="security_event",
        resource_id=str(len(ingested_events)),
        details=f"Imported & normalized {len(ingested_events)} logs ({payload.format}); alerts={alerts_count}, incidents={incidents_count}, partial={partial_count}, latency={latency_ms}ms.",
        request=request,
    )

    return {
        "processed": len(ingested_events),
        "partial_or_failed_parses": partial_count,
        "alerts_generated": alerts_count,
        "incidents_created": incidents_count,
        "detection_latency_ms": latency_ms,
        "sample_events": ingested_events[:5],
    }


@router.post("/api/datasets/ingest-real")
async def ingest_real_dataset(
    dataset: str = Query(default="openssh", pattern="^(openssh|linux)$"),
    count: int = Query(default=10, ge=1, le=50),
    request: Request = None,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Ingests the next batch of real Loghub OpenSSH or Linux logs through the detection engine."""
    existing_count = db.query(SecurityEvent).count()
    res = await ingest_real_dataset_batch(
        db,
        dataset=dataset,
        offset=(existing_count * 2) % 1400,
        limit=count,
    )
    if res["events"]:
        ev_data = SecurityEventOut.model_validate(res["events"][-1]).model_dump()
        await ws_manager.broadcast("security_event", ev_data)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="REAL_DATASET_INGEST",
        resource_type="dataset",
        resource_id=dataset,
        details=f"Ingested {res['processed']} real {dataset} log events (alerts={res['alerts_generated']}, incidents={res['incidents_created']}).",
        request=request,
    )
    return {
        "dataset": dataset,
        "processed": res["processed"],
        "alerts_generated": res["alerts_generated"],
        "incidents_created": res["incidents_created"],
    }


@router.post(
    "/api/intel/sync-feeds",
    dependencies=[Depends(rate_limit("sync_feeds", max_requests=10, window_seconds=60))],
)
async def sync_feeds(
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Synchronizes live public threat feeds (Blocklist.de SSH, Abuse.ch Feodo Tracker, Emerging Threats)."""
    counts = await sync_live_threat_feeds()
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="THREAT_FEEDS_SYNC",
        resource_type="ip_intel",
        resource_id="public-feeds",
        details=f"Synced live threat feeds: {counts}",
        request=request,
    )
    return {"status": "synced", "feeds": counts}


@router.get("/api/intel/ips", response_model=list[IPIntelligenceOut])
def list_ip_intel(
    malicious_only: bool = False,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(IPIntelligence)
    if malicious_only:
        q = q.filter(IPIntelligence.is_malicious.is_(True))
    return q.order_by(IPIntelligence.reputation_score.desc()).all()


_REDIS_STATUS_TTL_SECONDS = 15.0
_redis_status_cache: tuple[float, str] = (0.0, "not_configured")


def _cached_redis_status() -> str:
    """Probe Redis at most once per TTL; a blocking connect on every health request cost ~1s when Redis is down.

    Status can therefore be up to _REDIS_STATUS_TTL_SECONDS stale.
    """
    global _redis_status_cache
    checked_at, status = _redis_status_cache
    now = time.monotonic()
    if checked_at and now - checked_at < _REDIS_STATUS_TTL_SECONDS:
        return status

    status = "not_configured"
    if settings.REDIS_URL:
        try:
            import redis
            client = redis.Redis.from_url(
                settings.REDIS_URL,
                socket_connect_timeout=0.15,
                socket_timeout=0.15,
            )
            status = "connected" if client.ping() else "unreachable"
        except Exception:
            status = "unreachable"
    _redis_status_cache = (now, status)
    return status


@router.get("/api/system/health")
def system_health_metrics(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns real pipeline, database, origin, parse-status, and retention health metrics."""
    origin_rows = (
        db.query(SecurityEvent.data_origin, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.data_origin)
        .all()
    )
    parse_rows = (
        db.query(SecurityEvent.parse_status, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.parse_status)
        .all()
    )
    rules_total = db.query(DetectionRule).count()
    rules_enabled = db.query(DetectionRule).filter(DetectionRule.is_enabled.is_(True)).count()
    policies = db.query(DataRetentionPolicy).order_by(DataRetentionPolicy.resource_type.asc()).all()

    redis_status = _cached_redis_status()
    celery_status = get_celery_worker_status(redis_status)

    db_status = "healthy"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "unavailable"

    active_ml = (
        db.query(MLModelVersion)
        .filter(MLModelVersion.task_type == "supervised_binary", MLModelVersion.is_active.is_(True))
        .first()
    )
    job_rows = (
        db.query(MLTrainingJob.status, func.count(MLTrainingJob.id))
        .group_by(MLTrainingJob.status)
        .all()
    )
    job_queues = {st: int(cnt) for st, cnt in job_rows}

    if settings.OLLAMA_BASE_URL:
        ai_provider_status = "healthy"
        ai_provider_detail = f"Ollama ({settings.OLLAMA_MODEL})"
    elif settings.OPENAI_API_KEY and settings.ALLOW_EXTERNAL_AI_PROVIDERS:
        ai_provider_status = "healthy"
        ai_provider_detail = "OpenAI (gpt-4o-mini)"
    else:
        ai_provider_status = "healthy"
        ai_provider_detail = "Deterministic Evidence Engine"

    redis_component_status = (
        "healthy" if redis_status == "connected" else ("unknown" if redis_status == "not_configured" else "unavailable")
    )
    ml_component_status = "healthy" if active_ml is not None else "degraded"

    overall_status = (
        "unavailable"
        if db_status == "unavailable"
        else ("healthy" if redis_component_status == "healthy" and ml_component_status == "healthy" else "degraded")
    )

    return {
        "status": overall_status,
        "database_driver": "postgresql" if "postgres" in settings.DATABASE_URL else "sqlite",
        "redis_status": redis_status,
        "websocket_clients": len(ws_manager.active_connections),
        "components": {
            "api": {"status": "healthy", "detail": f"v{settings.VERSION}"},
            "database": {"status": db_status, "detail": "postgresql" if "postgres" in settings.DATABASE_URL else "sqlite"},
            "redis": {"status": redis_component_status, "detail": redis_status},
            "celery_worker": {"status": celery_status, "detail": "background worker inspect"},
            "websockets": {"status": "healthy", "detail": f"{len(ws_manager.active_connections)}/{settings.MAX_WS_CONNECTIONS}"},
            "ai_provider": {"status": ai_provider_status, "detail": ai_provider_detail},
            "ml_pipeline": {"status": ml_component_status, "detail": active_ml.version_tag if active_ml else "untrained"},
        },
        "job_queues": job_queues,
        "totals": {
            "events": db.query(SecurityEvent).count(),
            "alerts": db.query(Alert).count(),
            "incidents": db.query(Incident).count(),
            "ip_intel": db.query(IPIntelligence).count(),
        },
        "rules": {"enabled": rules_enabled, "total": rules_total},
        "origins": {origin: cnt for origin, cnt in origin_rows},
        "parse_status": {status: cnt for status, cnt in parse_rows},
        "retention_policies": [
            {
                "resource_type": p.resource_type,
                "retain_days": p.retain_days,
                "is_enabled": p.is_enabled,
                "last_applied_at": p.last_applied_at.isoformat() if p.last_applied_at else None,
            }
            for p in policies
        ],
    }


@router.get("/api/intel/ip/{ip_address}")
async def inspect_ip(
    ip_address: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        validated_ip = str(ipaddress.ip_address(ip_address.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid IP address: '{ip_address}'") from exc

    return await inspect_ip_with_correlations(db, validated_ip, enrich_external=True)


@router.post(
    "/api/intel/lookup",
    dependencies=[Depends(rate_limit("ip_lookup", max_requests=30, window_seconds=60))],
)
async def lookup_ip(
    payload: IPLookupRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    result = await inspect_ip_with_correlations(
        db,
        payload.ip_address.strip(),
        enrich_external=payload.enrich_external,
    )
    intel = result["intel"]
    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="IP_ENRICHMENT",
        resource_type="ip_intel",
        resource_id=intel["ip_address"],
        details=f"Looked up IP {intel['ip_address']} (score={intel['reputation_score']}, source={intel['source']}).",
        request=request,
    )
    return intel
