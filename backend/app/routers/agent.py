import asyncio
import json
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from ..agent import (
    build_agent_markdown_report,
    check_ai_engine_status,
    run_ai_analyst_investigation,
)
from ..auth import get_current_user, rate_limit, record_audit, require_admin, require_analyst
from ..database import SessionLocal, get_db
from ..models import AgentRun, DetectionRule, Incident, IncidentEvent, SecurityEvent, User
from ..schemas import (
    AgentFeedbackRequest,
    AgentInvestigateRequest,
    AgentRunOut,
    DetectionRuleOut,
    DetectionRuleUpdate,
    IncidentOut,
)
from ..services.runbooks import SOC_RUNBOOKS
from ..ws import ws_manager

router = APIRouter(tags=["AI Analyst & Detection Rules"])


@router.get("/api/rules", response_model=list[DetectionRuleOut])
def list_rules(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()


@router.get("/api/rules/metrics")
def list_rule_metrics(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Returns versioned detection rule performance metrics calculated from recorded events and feedback."""
    rules = db.query(DetectionRule).order_by(DetectionRule.id.asc()).all()
    events = db.query(SecurityEvent).all()
    metrics = []
    for r in rules:
        matched = [e for e in events if r.name.lower() in e.rule_triggered.lower()]
        total_hits = max(int(r.hit_count or 0), len(matched))
        fp = int(r.false_positive_count or 0)
        precision = round(((total_hits - fp) / total_hits) * 100, 1) if total_hits > 0 else None
        metrics.append({
            **DetectionRuleOut.model_validate(r).model_dump(),
            "observed_matches": len(matched),
            "effective_hits": total_hits,
            "precision_pct": precision,
        })
    return metrics


@router.patch("/api/rules/{rule_id}", response_model=DetectionRuleOut)
def update_rule(
    rule_id: int,
    payload: DetectionRuleUpdate,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found.")

    changes: list[str] = []
    if payload.threshold is not None:
        rule.threshold = payload.threshold
        changes.append(f"threshold={payload.threshold}")
    if payload.window_minutes is not None:
        rule.window_minutes = payload.window_minutes
        changes.append(f"window={payload.window_minutes}m")
    if payload.severity is not None:
        rule.severity = payload.severity
        changes.append(f"severity={payload.severity}")
    if payload.is_enabled is not None:
        rule.is_enabled = payload.is_enabled
        changes.append(f"enabled={payload.is_enabled}")
    if changes:
        rule.version = int(rule.version or 1) + 1

    db.commit()
    db.refresh(rule)

    record_audit(
        db,
        actor_email=admin.email,
        actor_role=admin.role,
        action="RULE_UPDATE",
        resource_type="detection_rule",
        resource_id=rule.code,
        details=f"Updated rule '{rule.name}': {', '.join(changes)}.",
        request=request,
    )
    return rule


@router.get("/api/agent/status")
async def get_agent_status(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    status_info = await check_ai_engine_status()
    status_info["total_runs"] = db.query(AgentRun).count()
    status_info["approved_runs"] = db.query(AgentRun).filter(AgentRun.status == "approved").count()
    return status_info


@router.get("/api/agent/runbooks")
def list_soc_runbooks(user: User = Depends(get_current_user)):
    return SOC_RUNBOOKS


@router.post(
    "/api/agent/investigate",
    response_model=AgentRunOut,
    dependencies=[Depends(rate_limit("ai_analyst", max_requests=20, window_seconds=60))],
)
async def investigate_with_agent(
    payload: AgentInvestigateRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    try:
        run = await run_ai_analyst_investigation(
            db=db,
            target_type=payload.target_type,
            target_id=payload.target_id,
            actor_email=user.email,
            analyst_question=payload.analyst_question,
            target_ip=payload.target_ip,
        )
    except ValueError as err:
        msg = str(err)
        code = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=code, detail=msg)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AGENT_INVESTIGATE",
        resource_type=payload.target_type,
        resource_id=payload.target_ip or str(payload.target_id),
        details=f"Ran AI Security Analyst ({run.model_used}, {len(run.tool_calls or [])} tools, {run.latency_ms}ms).",
        request=request,
    )
    return run


@router.post(
    "/api/agent/investigate/stream",
    dependencies=[Depends(rate_limit("ai_analyst", max_requests=20, window_seconds=60))],
)
async def investigate_with_agent_stream(
    payload: AgentInvestigateRequest,
    request: Request,
    user: User = Depends(require_analyst),
):
    queue: asyncio.Queue[Optional[dict]] = asyncio.Queue()

    async def on_progress(event: dict):
        await queue.put(event)

    async def worker():
        with SessionLocal() as stream_db:
            try:
                run = await run_ai_analyst_investigation(
                    db=stream_db,
                    target_type=payload.target_type,
                    target_id=payload.target_id,
                    actor_email=user.email,
                    analyst_question=payload.analyst_question,
                    target_ip=payload.target_ip,
                    on_progress=on_progress,
                )
                record_audit(
                    stream_db,
                    actor_email=user.email,
                    actor_role=user.role,
                    action="AGENT_INVESTIGATE_STREAM",
                    resource_type=payload.target_type,
                    resource_id=payload.target_ip or str(payload.target_id),
                    details=f"Streamed AI Security Analyst ({run.model_used}, {len(run.tool_calls or [])} tools).",
                    request=request,
                )
                await queue.put(
                    {
                        "type": "complete",
                        "run": AgentRunOut.model_validate(run).model_dump(mode="json"),
                    }
                )
            except Exception as exc:
                await queue.put({"type": "error", "detail": str(exc)})
            finally:
                await queue.put(None)

    async def event_stream():
        task = asyncio.create_task(worker())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item)}\n\n"
        finally:
            if not task.done():
                task.cancel()

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/api/agent/runs/{run_id}/feedback", response_model=AgentRunOut)
def submit_agent_feedback(
    run_id: int,
    payload: AgentFeedbackRequest,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    run = db.query(AgentRun).filter(AgentRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Agent run not found.")

    draft = dict(run.draft_incident or {})
    draft["analyst_feedback"] = {
        "rating": payload.rating,
        "notes": payload.notes.strip(),
        "reviewer": user.email,
        "reviewed_at": datetime.now(timezone.utc).isoformat(),
    }
    run.draft_incident = draft
    flag_modified(run, "draft_incident")
    db.commit()
    db.refresh(run)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AGENT_FEEDBACK",
        resource_type="agent_run",
        resource_id=str(run.id),
        details=f"Rated AI Analyst Run #{run.id} as '{payload.rating}'.",
        request=request,
    )
    return run


@router.get("/api/agent/runs", response_model=list[AgentRunOut])
def list_agent_runs(
    target_type: Optional[str] = None,
    target_id: Optional[int] = None,
    limit: int = Query(default=50, ge=1, le=200),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AgentRun)
    if target_type:
        q = q.filter(AgentRun.target_type == target_type)
    if target_id is not None:
        q = q.filter(AgentRun.target_id == target_id)
    return q.order_by(AgentRun.created_at.desc()).limit(limit).all()


@router.get("/api/agent/runs/{run_id}/report")
def export_agent_run_report(
    run_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    run = db.query(AgentRun).filter(AgentRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Agent run not found.")
    md = build_agent_markdown_report(run)
    return Response(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f"attachment; filename=threatscope-analyst-run-{run.id}.md"},
    )


@router.post("/api/agent/runs/{run_id}/approve")
async def approve_agent_run(
    run_id: int,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    run = db.query(AgentRun).filter(AgentRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Agent run not found.")

    now = datetime.now(timezone.utc)
    run.status = "approved"
    run.approved_by = user.email
    run.approved_at = now

    created_or_updated_incident: Optional[Incident] = None

    if run.target_type == "incident":
        inc = db.query(Incident).filter(Incident.id == run.target_id).first()
        if inc:
            timeline = list(inc.timeline or [])
            timeline.append({
                "ts": now.isoformat(),
                "actor": user.full_name,
                "message": f"Approved AI Analyst Run #{run.id} findings and recommended containment plan.",
            })
            inc.timeline = timeline
            inc.updated_at = now
            created_or_updated_incident = inc
    else:
        draft = run.draft_incident or {}
        inc_num = db.query(Incident).count() + 101
        code = f"INC-{inc_num}"
        inc = Incident(
            incident_code=code,
            title=draft.get("title") or f"Analyst-Approved Investigation (Run #{run.id})",
            description=draft.get("evidence_summary") or run.summary,
            severity=draft.get("severity") or "high",
            status="investigating",
            assignee_name=user.full_name,
            source_ip=draft.get("source_ip") or "",
            affected_assets=draft.get("affected_assets") or [],
            timeline=[
                {
                    "ts": now.isoformat(),
                    "actor": user.full_name,
                    "message": f"Approved AI Analyst Run #{run.id} draft and opened {code}.",
                }
            ],
            created_at=now,
            updated_at=now,
        )
        db.add(inc)
        db.commit()
        db.refresh(inc)
        if inc.source_ip:
            evs = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.source_ip == inc.source_ip)
                .order_by(SecurityEvent.timestamp.desc())
                .limit(5)
                .all()
            )
            for ev in evs:
                db.add(IncidentEvent(incident_id=inc.id, event_id=ev.id))
        created_or_updated_incident = inc

    db.commit()
    db.refresh(run)

    if created_or_updated_incident:
        db.refresh(created_or_updated_incident)
        await ws_manager.broadcast(
            "incident",
            IncidentOut.model_validate(created_or_updated_incident).model_dump(),
        )

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AGENT_ACTION_APPROVED",
        resource_type="agent_run",
        resource_id=str(run.id),
        details=f"Approved AI Analyst Run #{run.id} (incident={created_or_updated_incident.incident_code if created_or_updated_incident else 'none'}).",
        request=request,
    )

    return {
        "agent_run": AgentRunOut.model_validate(run).model_dump(),
        "incident": IncidentOut.model_validate(created_or_updated_incident).model_dump() if created_or_updated_incident else None,
    }


@router.post("/api/agent/runs/{run_id}/dismiss", response_model=AgentRunOut)
def dismiss_agent_run(
    run_id: int,
    request: Request,
    user: User = Depends(require_analyst),
    db: Session = Depends(get_db),
):
    run = db.query(AgentRun).filter(AgentRun.id == run_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Agent run not found.")
    run.status = "dismissed"
    run.approved_by = user.email
    run.approved_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(run)

    record_audit(
        db,
        actor_email=user.email,
        actor_role=user.role,
        action="AGENT_ACTION_DISMISSED",
        resource_type="agent_run",
        resource_id=str(run.id),
        details=f"Dismissed AI Analyst Run #{run.id}.",
        request=request,
    )
    return run
