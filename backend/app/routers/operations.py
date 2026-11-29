from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth import get_current_user, record_audit, require_analyst
from ..database import get_db
from ..models import (
    Alert,
    DetectionRule,
    Incident,
    IncidentEvent,
    SecurityEvent,
    User,
)
from ..schemas import (
    AlertOut,
    AlertUpdate,
    ContainmentActionRequest,
    IncidentCreate,
    IncidentNoteCreate,
    IncidentOut,
    IncidentUpdate,
)
from ..services.incidents import (
    build_executive_summary,
    build_single_incident_markdown,
    export_executive_report_payload,
    fetch_incident_detail,
)
from ..ws import ws_manager

router = APIRouter(tags=["Alerts, Incidents & Reports"])


@router.get("/api/alerts", response_model=list[AlertOut])
def list_alerts(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=300),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Alert)
    if status and status != "all":
        q = q.filter(Alert.status == status)
    if severity and severity != "all":
        q = q.filter(Alert.severity == severity)
    return q.order_by(Alert.created_at.desc()).limit(limit).all()


@router.patch("/api/alerts/{alert_id}", response_model=AlertOut)
async def update_alert(
    alert_id: int,
    payload: AlertUpdate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    changes: list[str] = []
    if payload.status is not None:
        alert.status = payload.status
        changes.append(f"status={payload.status}")
        if payload.status in ("acknowledged", "resolved"):
            alert.acknowledged_by = user.email
    if payload.assigned_to is not None:
        alert.assigned_to = payload.assigned_to or None
        changes.append(f"assigned_to={payload.assigned_to or 'unassigned'}")
    if payload.false_positive is not None:
        alert.false_positive = payload.false_positive
        changes.append(f"false_positive={payload.false_positive}")
        if payload.false_positive:
            rule = db.query(DetectionRule).filter(DetectionRule.name == alert.rule_name).first()
            if rule:
                rule.false_positive_count = int(rule.false_positive_count or 0) + 1
            if alert.event_id:
                ev = db.query(SecurityEvent).filter(SecurityEvent.id == alert.event_id).first()
                if ev:
                    ev.detection_status = "false_positive"

    db.commit()
    db.refresh(alert)

    out = AlertOut.model_validate(alert)
    await ws_manager.broadcast("alert_update", out.model_dump())

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="ALERT_UPDATE",
        resource_type="alert",
        resource_id=str(alert.id),
        details=f"Updated alert #{alert.id}: {', '.join(changes)}.",
        request=request,
    )
    return out


@router.post("/api/alerts/{alert_id}/contain")
async def verify_alert_containment(
    alert_id: int,
    payload: ContainmentActionRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    """Records an authorized containment / verified block action separating detection from response."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")

    alert.status = "resolved" if payload.action == "verified_blocked" else "acknowledged"
    alert.acknowledged_by = user.email

    updated_events = 0
    if alert.event_id:
        ev = db.query(SecurityEvent).filter(SecurityEvent.id == alert.event_id).first()
        if ev:
            ev.response_status = payload.action
            if payload.action == "verified_blocked":
                ev.status = "blocked"
            updated_events += 1

    # Also update recent uncontained events from the same source IP linked to this alert rule
    related_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.source_ip == alert.source_ip,
            SecurityEvent.response_status == "pending_review",
        )
        .all()
    )
    for ev in related_events:
        ev.response_status = payload.action
        if payload.action == "verified_blocked":
            ev.status = "blocked"
        updated_events += 1

    db.commit()
    db.refresh(alert)

    out = AlertOut.model_validate(alert)
    await ws_manager.broadcast("alert_update", out.model_dump())

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="CONTAINMENT_VERIFIED_BLOCK" if payload.action == "verified_blocked" else "CONTAINMENT_UPDATED",
        resource_type="alert",
        resource_id=str(alert.id),
        details=f"Verified containment '{payload.action}' for IP {alert.source_ip} across {updated_events} event(s). {payload.notes}".strip(),
        request=request,
    )
    return {
        "alert": out.model_dump(),
        "response_status": payload.action,
        "updated_events": updated_events,
    }


@router.get("/api/incidents", response_model=list[IncidentOut])
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(Incident)
    if status and status != "all":
        q = q.filter(Incident.status == status)
    if severity and severity != "all":
        q = q.filter(Incident.severity == severity)
    return q.order_by(Incident.updated_at.desc()).all()


@router.get("/api/incidents/{incident_id}")
def get_incident_detail(
    incident_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    detail = fetch_incident_detail(db, incident_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return detail


@router.post("/api/incidents", response_model=IncidentOut, status_code=201)
async def create_incident(
    payload: IncidentCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    inc_num = db.query(Incident).count() + 101
    code = f"INC-{inc_num}"

    incident = Incident(
        incident_code=code,
        title=payload.title,
        description=payload.description,
        severity=payload.severity,
        status="open",
        assignee_name=payload.assignee_name or user.full_name,
        source_ip=payload.source_ip,
        affected_assets=payload.affected_assets,
        timeline=[
            {
                "ts": now.isoformat(),
                "actor": user.full_name,
                "message": f"Incident {code} opened manually.",
            }
        ],
        created_at=now,
        updated_at=now,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)

    if incident.source_ip:
        matching = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.source_ip == incident.source_ip)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(5)
            .all()
        )
        for ev in matching:
            db.add(IncidentEvent(incident_id=incident.id, event_id=ev.id))
        db.commit()

    out = IncidentOut.model_validate(incident)
    await ws_manager.broadcast("incident", out.model_dump())

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="INCIDENT_CREATE",
        resource_type="incident",
        resource_id=code,
        details=f"Created incident '{payload.title}' ({payload.severity}).",
        request=request,
    )
    return out


@router.patch("/api/incidents/{incident_id}", response_model=IncidentOut)
async def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    now = datetime.now(timezone.utc)
    timeline = list(incident.timeline or [])
    changes: list[str] = []

    if payload.status and payload.status != incident.status:
        changes.append(f"status: {incident.status} -> {payload.status}")
        incident.status = payload.status
    if payload.severity and payload.severity != incident.severity:
        changes.append(f"severity: {incident.severity} -> {payload.severity}")
        incident.severity = payload.severity
    if payload.assignee_name is not None and payload.assignee_name != incident.assignee_name:
        changes.append(f"assignee: {payload.assignee_name}")
        incident.assignee_name = payload.assignee_name
    if payload.assignee_id is not None:
        incident.assignee_id = payload.assignee_id
    if payload.resolution_notes is not None:
        incident.resolution_notes = payload.resolution_notes
        changes.append("updated resolution notes")

    if changes:
        timeline.append(
            {
                "ts": now.isoformat(),
                "actor": user.full_name,
                "message": f"Updated {', '.join(changes)}.",
            }
        )
    incident.timeline = timeline
    incident.updated_at = now
    db.commit()
    db.refresh(incident)

    out = IncidentOut.model_validate(incident)
    await ws_manager.broadcast("incident_update", out.model_dump())

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="INCIDENT_UPDATE",
        resource_type="incident",
        resource_id=incident.incident_code,
        details=f"Updated {incident.incident_code}: {', '.join(changes) or 'metadata'}",
        request=request,
    )
    return out


@router.post("/api/incidents/{incident_id}/notes", response_model=IncidentOut)
async def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found.")

    now = datetime.now(timezone.utc)
    timeline = list(incident.timeline or [])
    timeline.append(
        {
            "ts": now.isoformat(),
            "actor": user.full_name,
            "message": payload.note,
        }
    )
    incident.timeline = timeline
    incident.updated_at = now
    db.commit()
    db.refresh(incident)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="INCIDENT_NOTE",
        resource_type="incident",
        resource_id=incident.incident_code,
        details=f"Added investigation note to {incident.incident_code}.",
        request=request,
    )
    return IncidentOut.model_validate(incident)


@router.get("/api/incidents/{incident_id}/report")
def export_single_incident_report(
    incident_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    detail = fetch_incident_detail(db, incident_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Incident not found.")
    inc = detail["incident"]
    md = build_single_incident_markdown(detail)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f"attachment; filename={inc['incident_code'].lower()}-report.md"},
    )


@router.get("/api/reports/summary")
def get_report_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return build_executive_summary(db)


@router.get("/api/reports/export")
def export_report(
    format: str = Query(default="markdown", pattern="^(markdown|json|csv)$"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    content, media_type, filename = export_executive_report_payload(db, format)
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
