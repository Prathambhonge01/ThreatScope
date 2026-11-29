import csv
import io
import json
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth import get_current_user, record_audit, require_analyst
from ..database import get_db
from ..models import (
    AgentRun,
    Alert,
    DetectionRule,
    IPIntelligence,
    Incident,
    IncidentEvent,
    SecurityEvent,
    User,
)
from ..schemas import (
    AgentRunOut,
    AlertOut,
    AlertUpdate,
    IncidentCreate,
    IncidentNoteCreate,
    IncidentOut,
    IncidentUpdate,
    SecurityEventOut,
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
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")

    linked_events = (
        db.query(SecurityEvent)
        .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
        .filter(IncidentEvent.incident_id == inc.id)
        .order_by(SecurityEvent.timestamp.desc())
        .all()
    )
    if not linked_events and inc.source_ip:
        linked_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.source_ip == inc.source_ip)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(15)
            .all()
        )

    related_alerts = (
        db.query(Alert)
        .filter(Alert.source_ip == inc.source_ip)
        .order_by(Alert.created_at.desc())
        .limit(10)
        .all()
        if inc.source_ip
        else []
    )
    agent_runs = (
        db.query(AgentRun)
        .filter(AgentRun.target_type == "incident", AgentRun.target_id == inc.id)
        .order_by(AgentRun.created_at.desc())
        .all()
    )

    return {
        "incident": IncidentOut.model_validate(inc).model_dump(),
        "linked_events": [SecurityEventOut.model_validate(e).model_dump() for e in linked_events],
        "related_alerts": [AlertOut.model_validate(a).model_dump() for a in related_alerts],
        "agent_runs": [AgentRunOut.model_validate(r).model_dump() for r in agent_runs],
    }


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
    detail = get_incident_detail(incident_id, user=user, db=db)
    inc = detail["incident"]
    lines = [
        f"# Incident Investigation Report — {inc['incident_code']}",
        f"**Title:** {inc['title']}",
        f"**Severity:** {inc['severity'].upper()} | **Status:** {inc['status'].upper()}",
        f"**Assigned Analyst:** {inc['assignee_name']}",
        f"**Source IP:** `{inc['source_ip'] or 'N/A'}`",
        "",
        "## Summary",
        inc["description"] or "No description provided.",
        "",
        "## Evidence Events",
    ]
    for ev in detail["linked_events"]:
        lines.append(
            f"- `Event #{ev['id']}` ({ev['timestamp']}): **{ev['event_type']}** on `{ev['endpoint']}` by `{ev['username']}` — Risk `{ev['risk_score']}/100` ({ev['rule_triggered']})"
        )
    lines.extend(["", "## Investigation Timeline"])
    for item in inc.get("timeline") or []:
        lines.append(f"- `{item['ts']}` **{item['actor']}**: {item['message']}")
    if inc.get("resolution_notes"):
        lines.extend(["", "## Resolution & Containment Notes", inc["resolution_notes"]])

    return Response(
        content="\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": f"attachment; filename={inc['incident_code'].lower()}-report.md"},
    )


@router.get("/api/reports/summary")
def get_report_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    alerts = db.query(Alert).order_by(Alert.created_at.desc()).all()
    incidents = db.query(Incident).order_by(Incident.created_at.desc()).all()
    rules = db.query(DetectionRule).all()
    malicious_ips = (
        db.query(IPIntelligence)
        .filter(IPIntelligence.is_malicious.is_(True))
        .order_by(IPIntelligence.reputation_score.desc())
        .all()
    )

    crit = sum(1 for e in events if e.severity == "critical")
    high = sum(1 for e in events if e.severity == "high")
    med = sum(1 for e in events if e.severity == "medium")
    low = sum(1 for e in events if e.severity == "low")
    blocked = sum(1 for e in events if e.status == "blocked")
    resolved_inc = sum(1 for i in incidents if i.status in ("contained", "resolved"))

    rules_summary = [
        {
            "code": r.code,
            "name": r.name,
            "severity": r.severity,
            "is_enabled": r.is_enabled,
            "hits": sum(1 for e in events if r.name.lower() in e.rule_triggered.lower()),
        }
        for r in rules
    ]

    return {
        "generated_at": now.isoformat(),
        "platform": "ThreatScope AI-Assisted Security Operations Platform",
        "metrics": {
            "total_events": len(events),
            "critical_events": crit,
            "high_events": high,
            "medium_events": med,
            "low_events": low,
            "blocked_threats": blocked,
            "total_alerts": len(alerts),
            "open_alerts": sum(1 for a in alerts if a.status == "open"),
            "total_incidents": len(incidents),
            "mitigated_incidents": resolved_inc,
            "tracked_malicious_ips": len(malicious_ips),
        },
        "rules_summary": rules_summary,
        "top_threats": [
            {
                "ip": ip.ip_address,
                "country": ip.country,
                "score": ip.reputation_score,
                "category": ip.threat_category,
                "reports": ip.abuse_reports,
            }
            for ip in malicious_ips[:8]
        ],
        "incidents": [IncidentOut.model_validate(i).model_dump() for i in incidents],
    }


@router.get("/api/reports/export")
def export_report(
    format: str = Query(default="markdown", pattern="^(markdown|json|csv)$"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    summary = get_report_summary(user=user, db=db)
    m = summary["metrics"]

    if format == "json":
        content = json.dumps(summary, indent=2, default=str)
        return Response(
            content=content,
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=threatscope-security-report.json"},
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Timestamp", "Source IP", "Destination IP", "Source System", "Country", "Event Type", "Username", "Endpoint", "Severity", "Risk Score", "Status", "Rule Triggered"])
        for ev in db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(500).all():
            writer.writerow([
                ev.id,
                ev.timestamp.isoformat(),
                ev.source_ip,
                ev.destination_ip,
                ev.source_system,
                ev.country,
                ev.event_type,
                ev.username,
                ev.endpoint,
                ev.severity,
                ev.risk_score,
                ev.status,
                ev.rule_triggered,
            ])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=threatscope-events-export.csv"},
        )

    lines = [
        "# ThreatScope Executive Security Posture Report",
        f"**Generated:** {summary['generated_at']}",
        "",
        "## 1. Executive Telemetry & Severity Summary",
        f"- **Total Security Events:** {m['total_events']}",
        f"- **Severity Breakdown:** {m['critical_events']} Critical | {m['high_events']} High | {m['medium_events']} Medium | {m['low_events']} Low",
        f"- **Automated Blocks Enforced:** {m['blocked_threats']}",
        f"- **Open Alerts:** {m['open_alerts']} (of {m['total_alerts']} total)",
        f"- **Incidents Mitigated:** {m['mitigated_incidents']} / {m['total_incidents']}",
        "",
        "## 2. Detection Rule Summary",
        "| Rule Name | Severity | Enabled | Matched Events |",
        "|---|---|---|---:|",
    ]
    for r in summary["rules_summary"]:
        lines.append(f"| {r['name']} | {r['severity'].upper()} | {'Yes' if r['is_enabled'] else 'No'} | {r['hits']} |")

    lines.extend([
        "",
        "## 3. Top Threat Indicators (IP Reputation)",
        "| IP Address | Country | Risk Score | Category | Abuse Reports |",
        "|---|---|---:|---|---:|",
    ])
    for t in summary["top_threats"]:
        lines.append(f"| `{t['ip']}` | {t['country']} | {t['score']}/100 | {t['category']} | {t['reports']} |")

    lines.extend(["", "## 4. Incident Response Summary"])
    for inc in summary["incidents"]:
        lines.append(
            f"- **{inc['incident_code']}** [{inc['severity'].upper()} / {inc['status'].upper()}]: {inc['title']} (Assignee: {inc['assignee_name']}, Source IP: `{inc['source_ip'] or 'N/A'}`)"
        )
        if inc.get("resolution_notes"):
            lines.append(f"  - *Notes:* {inc['resolution_notes']}")

    return Response(
        content="\n".join(lines),
        media_type="text/markdown",
        headers={"Content-Disposition": "attachment; filename=threatscope-executive-report.md"},
    )
