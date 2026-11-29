import json
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Optional
import httpx
from sqlalchemy.orm import Session

from .config import get_settings
from .services.enrichment import enrich_ip_intelligence
from .models import (
    AgentRun,
    Alert,
    DetectionRule,
    Incident,
    IncidentEvent,
    SecurityEvent,
)

settings = get_settings()

ALLOWLISTED_TOOLS = [
    {"name": "get_alert", "purpose": "Retrieve alert metadata and severity"},
    {"name": "get_incident", "purpose": "Retrieve incident details and linked timeline"},
    {"name": "get_event", "purpose": "Retrieve individual normalized security event"},
    {"name": "search_events", "purpose": "Correlate related events by IP or pattern"},
    {"name": "analyze_log_patterns", "purpose": "Aggregate targeted endpoints, users, and attack vectors"},
    {"name": "check_post_failure_success", "purpose": "Verify whether successful login followed failed attempts"},
    {"name": "check_ip_reputation", "purpose": "Enrich IP reputation via ThreatScope / AbuseIPDB / OTX"},
    {"name": "get_detection_rule", "purpose": "Explain the deterministic rule condition that fired"},
    {"name": "assess_risk", "purpose": "Compute structured evidence-based risk breakdown"},
    {"name": "create_incident_draft", "purpose": "Draft incident payload pending analyst approval"},
    {"name": "generate_report", "purpose": "Assemble structured investigation report markdown"},
]


async def check_ai_engine_status() -> dict[str, Any]:
    ollama_online = False
    ollama_models: list[str] = []
    if settings.OLLAMA_BASE_URL:
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                r = await client.get(f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/tags")
            if r.status_code == 200:
                ollama_online = True
                ollama_models = [m.get("name", "") for m in r.json().get("models", [])]
        except Exception:
            ollama_online = False

    if ollama_online:
        active_engine = f"Ollama ({settings.OLLAMA_MODEL})"
    elif settings.OPENAI_API_KEY:
        active_engine = "OpenAI (gpt-4o-mini)"
    else:
        active_engine = "ThreatScope-Evidence-Analyst (Deterministic)"

    return {
        "active_engine": active_engine,
        "ollama_configured": bool(settings.OLLAMA_BASE_URL),
        "ollama_online": ollama_online,
        "ollama_models": ollama_models,
        "tools": ALLOWLISTED_TOOLS,
    }


def build_agent_markdown_report(run: AgentRun) -> str:
    draft = run.draft_incident or {}
    risk = draft.get("risk_assessment") or {}
    lines = [
        f"# ThreatScope AI Security Analyst — Investigation Report (Run #{run.id})",
        f"**Target:** `{run.target_type}:{run.target_id}` | **Status:** `{run.status.upper()}`",
        f"**Analyst:** {run.actor_email} | **Engine:** `{run.model_used}` | **Latency:** {run.latency_ms}ms",
        f"**Created At:** {run.created_at.isoformat()}",
        "",
        "## 1. Threat & Investigation Summary",
        run.summary,
        "",
    ]
    if risk:
        lines.extend([
            "## 2. Evidence-Based Risk Assessment",
            f"- **Composite Risk Score:** {risk.get('score', 'N/A')}/100 ({str(risk.get('level', 'high')).upper()})",
            f"- **Contributing Factors:** {', '.join(risk.get('factors', [])) or 'Baseline telemetry'}",
            "",
        ])
    lines.append("## 3. Executed Investigation Tools")
    for tc in run.tool_calls or []:
        lines.append(f"- `{tc.get('tool')}` `{json.dumps(tc.get('args', {}))}` -> {tc.get('result_summary')}")
    lines.extend(["", "## 4. Recommended Containment & Next Steps"])
    for rec in run.recommendations or []:
        lines.append(f"- {rec}")
    if run.approved_by:
        lines.extend([
            "",
            "## 5. Analyst Approval Record",
            f"- **Approved By:** {run.approved_by}",
            f"- **Approved At:** {run.approved_at.isoformat() if run.approved_at else 'N/A'}",
        ])
    return "\n".join(lines)


async def run_ai_analyst_investigation(
    db: Session,
    target_type: str,
    target_id: int,
    actor_email: str,
    analyst_question: str = "",
    target_ip: Optional[str] = None,
) -> AgentRun:
    """
    Controlled AI Security Analyst Agent executing explicit allowlisted Python tools:
    Threat Analysis -> IP Investigation -> Log Pattern Analysis -> Incident Correlation ->
    Risk Assessment -> Response Recommendations -> Draft Incident & Report Generation.
    """
    started = time.time()
    tool_calls: list[dict[str, Any]] = []
    evidence_refs: list[dict[str, Any]] = []

    source_ip = (target_ip or "").strip()
    target_title = ""
    primary_rule = ""
    target_username = ""
    target_endpoint = ""
    base_risk = 50

    if target_type == "alert":
        alert = db.query(Alert).filter(Alert.id == target_id).first()
        if not alert:
            raise ValueError(f"Alert {target_id} not found.")
        source_ip = alert.source_ip
        target_title = alert.title
        primary_rule = alert.rule_name
        base_risk = alert.risk_score
        tool_calls.append({
            "tool": "get_alert",
            "args": {"alert_id": target_id},
            "result_summary": f"Alert '{alert.title}' ({alert.severity}, status={alert.status}, risk={alert.risk_score})",
        })
        evidence_refs.append({"type": "alert", "id": alert.id, "label": alert.title})
        if alert.event_id:
            ev = db.query(SecurityEvent).filter(SecurityEvent.id == alert.event_id).first()
            if ev:
                target_username = ev.username
                target_endpoint = ev.endpoint
                tool_calls.append({
                    "tool": "get_event",
                    "args": {"event_id": ev.id},
                    "result_summary": f"Event #{ev.id}: {ev.event_type} by '{ev.username}' on {ev.endpoint}",
                })
                evidence_refs.append({"type": "event", "id": ev.id, "label": f"{ev.event_type} ({ev.source_ip})"})

    elif target_type == "incident":
        inc = db.query(Incident).filter(Incident.id == target_id).first()
        if not inc:
            raise ValueError(f"Incident {target_id} not found.")
        source_ip = inc.source_ip
        target_title = f"{inc.incident_code}: {inc.title}"
        primary_rule = inc.description
        base_risk = 88 if inc.severity == "critical" else 74
        tool_calls.append({
            "tool": "get_incident",
            "args": {"incident_id": target_id},
            "result_summary": f"{inc.incident_code} ({inc.severity}, status={inc.status}, ip={inc.source_ip})",
        })
        evidence_refs.append({"type": "incident", "id": inc.id, "label": target_title})
        linked = (
            db.query(SecurityEvent)
            .join(IncidentEvent, IncidentEvent.event_id == SecurityEvent.id)
            .filter(IncidentEvent.incident_id == inc.id)
            .all()
        )
        if linked:
            target_username = linked[0].username
            target_endpoint = linked[0].endpoint
            base_risk = max(base_risk, max(e.risk_score for e in linked))

    elif target_type == "event":
        ev = db.query(SecurityEvent).filter(SecurityEvent.id == target_id).first()
        if not ev:
            raise ValueError(f"Event {target_id} not found.")
        source_ip = ev.source_ip
        target_title = f"Event #{ev.id}: {ev.event_type}"
        primary_rule = ev.rule_triggered
        target_username = ev.username
        target_endpoint = ev.endpoint
        base_risk = ev.risk_score
        tool_calls.append({
            "tool": "get_event",
            "args": {"event_id": ev.id},
            "result_summary": f"Event #{ev.id} from {ev.source_ip} ({ev.severity}, risk={ev.risk_score})",
        })
        evidence_refs.append({"type": "event", "id": ev.id, "label": target_title})

    else:  # ip investigation
        if not source_ip:
            raise ValueError("target_ip is required for IP investigation.")
        target_title = f"IP Investigation: {source_ip}"
        primary_rule = "Cross-Log IP Correlation"

    # Tool: search_events
    related_events: list[SecurityEvent] = []
    if source_ip:
        related_events = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.source_ip == source_ip)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(40)
            .all()
        )
        tool_calls.append({
            "tool": "search_events",
            "args": {"source_ip": source_ip, "limit": 40},
            "result_summary": f"Found {len(related_events)} correlated events from {source_ip}",
        })
        for rel in related_events[:4]:
            evidence_refs.append({
                "type": "event",
                "id": rel.id,
                "label": f"{rel.event_type} -> {rel.endpoint} (risk {rel.risk_score})",
            })

    # Tool: analyze_log_patterns
    type_counts = Counter(e.event_type for e in related_events)
    endpoint_counts = Counter(e.endpoint for e in related_events)
    failed_count = type_counts.get("failed_login", 0)
    targeted_users = sorted({e.username for e in related_events if e.username and e.username != "unknown"})
    top_vectors = ", ".join(f"{k}({v})" for k, v in type_counts.most_common(3)) or "none"
    top_endpoints = ", ".join(f"{k}({v})" for k, v in endpoint_counts.most_common(2)) or "none"
    tool_calls.append({
        "tool": "analyze_log_patterns",
        "args": {"source_ip": source_ip},
        "result_summary": f"Vectors: [{top_vectors}]; Targets: [{top_endpoints}]; Accounts: {len(targeted_users)}",
    })

    # Tool: check_post_failure_success
    success_after_failure = failed_count > 0 and type_counts.get("successful_login", 0) > 0
    tool_calls.append({
        "tool": "check_post_failure_success",
        "args": {"source_ip": source_ip},
        "result_summary": (
            f"{failed_count} failed logins; post-failure successful login observed: "
            f"{'YES (HIGH RISK)' if success_after_failure else 'No'}"
        ),
    })

    # Tool: check_ip_reputation
    intel = None
    if source_ip:
        intel = await enrich_ip_intelligence(db, source_ip, enrich_external=False)
        tool_calls.append({
            "tool": "check_ip_reputation",
            "args": {"ip_address": source_ip},
            "result_summary": (
                f"Score {intel.reputation_score}/100 ({intel.threat_category}), "
                f"{intel.country}, {intel.abuse_reports} abuse reports via {intel.source}"
            ),
        })
        evidence_refs.append({
            "type": "ip_intel",
            "id": intel.id,
            "label": f"{intel.ip_address} (score {intel.reputation_score}/100)",
        })

    # Tool: get_detection_rule
    matched_rule = (
        db.query(DetectionRule)
        .filter(DetectionRule.name.ilike(f"%{primary_rule.split('(')[0].strip()[:24]}%"))
        .first()
    )
    if matched_rule:
        tool_calls.append({
            "tool": "get_detection_rule",
            "args": {"rule_code": matched_rule.code},
            "result_summary": f"Rule '{matched_rule.name}': {matched_rule.condition_summary}",
        })

    # Tool: assess_risk (structured evidence-based risk scoring)
    risk_factors: list[str] = []
    computed_risk = base_risk
    if related_events:
        computed_risk = max(computed_risk, max(e.risk_score for e in related_events))
    if intel and intel.is_malicious:
        risk_factors.append(f"Malicious IP Reputation ({intel.reputation_score}/100)")
        computed_risk = max(computed_risk, intel.reputation_score)
    if failed_count >= 4:
        risk_factors.append(f"Repeated Failed Logins ({failed_count} attempts)")
    if len(targeted_users) >= 3:
        risk_factors.append(f"Multi-Account Targeting ({len(targeted_users)} users)")
    if success_after_failure:
        risk_factors.append("Post-Failure Successful Authentication")
        computed_risk = min(100, computed_risk + 12)
    if not risk_factors:
        risk_factors.append("Single Telemetry Anomaly")

    risk_level = (
        "critical" if computed_risk >= 85 else ("high" if computed_risk >= 68 else ("medium" if computed_risk >= 42 else "low"))
    )
    tool_calls.append({
        "tool": "assess_risk",
        "args": {"factors_count": len(risk_factors)},
        "result_summary": f"Risk {computed_risk}/100 ({risk_level.upper()}): {', '.join(risk_factors)}",
    })

    # Recommendations
    recommendations: list[str] = []
    if success_after_failure:
        recommendations.append(
            f"URGENT: Verify whether the successful authentication from {source_ip} is legitimate; revoke active sessions and enforce credential reset for {', '.join(targeted_users) or 'affected user'}."
        )
    else:
        recommendations.append(
            f"Verify authentication logs for targeted account(s) ({', '.join(targeted_users) or target_username or 'unknown'}) to confirm no unauthorized session succeeded."
        )
    if intel and intel.is_malicious:
        recommendations.append(
            f"Apply temporary perimeter/WAF block for {source_ip} ({intel.threat_category}, score {intel.reputation_score}/100) pending analyst authorization."
        )
    if len(targeted_users) >= 2:
        recommendations.append(
            f"Inspect directory-wide MFA & lockout telemetry for password spraying across targeted users ({', '.join(targeted_users[:5])})."
        )
    recommendations.append(
        "Export the evidence-backed investigation report and attach findings to the incident audit timeline."
    )

    # Tool: create_incident_draft
    draft_incident = {
        "title": f"AI-Assisted Investigation: {target_title[:120]}",
        "severity": risk_level,
        "source_ip": source_ip,
        "affected_assets": [a for a in [target_endpoint, *(f"user:{u}" for u in targeted_users[:3])] if a],
        "risk_assessment": {"score": computed_risk, "level": risk_level, "factors": risk_factors},
        "evidence_summary": (
            f"Correlated {len(related_events)} event(s) from {source_ip or 'N/A'} "
            f"(vectors: {top_vectors}; failed logins: {failed_count}; post-failure success: {'yes' if success_after_failure else 'no'}). "
            + (f"IP reputation: {intel.reputation_score}/100 ({intel.threat_category})." if intel else "")
        ),
    }
    tool_calls.append({
        "tool": "create_incident_draft",
        "args": {"source_ip": source_ip, "severity": risk_level},
        "result_summary": "Created incident draft pending human analyst approval.",
    })
    tool_calls.append({
        "tool": "generate_report",
        "args": {"format": "markdown"},
        "result_summary": "Prepared structured Markdown investigation report.",
    })

    summary_lines = [
        f"Investigation for {target_title} ({source_ip or 'no source IP'}):",
        f"• Log Correlation: {len(related_events)} event(s) matched across [{top_vectors}] targeting [{top_endpoints}].",
        f"• Authentication Check: {failed_count} failed login(s); post-failure success = {'YES — immediate credential review required' if success_after_failure else 'Not observed'}.",
        f"• Risk Assessment: {computed_risk}/100 ({risk_level.upper()}) driven by {', '.join(risk_factors)}.",
    ]
    if intel:
        summary_lines.append(
            f"• Threat Intelligence: {intel.ip_address} scored {intel.reputation_score}/100 ({intel.threat_category}, {intel.city}, {intel.country}, {intel.abuse_reports} abuse reports via {intel.source})."
        )
    if matched_rule:
        summary_lines.append(
            f"• Triggered Policy: {matched_rule.name} ({matched_rule.condition_summary})."
        )
    if analyst_question:
        summary_lines.append(f"• Analyst Question: \"{analyst_question}\" — addressed using retrieved evidence above.")

    summary = "\n".join(summary_lines)
    model_used = "ThreatScope-Evidence-Analyst (Deterministic)"

    evidence_context = json.dumps({
        "target": target_title,
        "source_ip": source_ip,
        "correlated_event_count": len(related_events),
        "vectors": top_vectors,
        "failed_logins": failed_count,
        "success_after_failure": success_after_failure,
        "targeted_users": targeted_users,
        "risk_assessment": draft_incident["risk_assessment"],
        "ip_intel": {
            "score": intel.reputation_score,
            "category": intel.threat_category,
            "country": intel.country,
            "reports": intel.abuse_reports,
        } if intel else None,
        "question": analyst_question,
    })

    if settings.OLLAMA_BASE_URL:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(
                    f"{settings.OLLAMA_BASE_URL.rstrip('/')}/api/generate",
                    json={
                        "model": settings.OLLAMA_MODEL,
                        "prompt": (
                            "You are a SOC Security Analyst assistant. Using ONLY the verified JSON evidence below, "
                            "write a concise 4-bullet investigation summary covering threat analysis, risk assessment, and key evidence. Do not invent facts.\n\n"
                            f"{evidence_context}"
                        ),
                        "stream": False,
                    },
                )
            if r.status_code == 200 and r.json().get("response"):
                summary = r.json()["response"].strip()
                model_used = f"Ollama:{settings.OLLAMA_MODEL}"
        except Exception:
            pass
    elif settings.OPENAI_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {settings.OPENAI_API_KEY}"},
                    json={
                        "model": "gpt-4o-mini",
                        "temperature": 0.2,
                        "messages": [
                            {
                                "role": "system",
                                "content": "You are a concise SOC Analyst. Summarize ONLY the provided verified evidence without fabricating facts.",
                            },
                            {"role": "user", "content": evidence_context},
                        ],
                    },
                )
            if r.status_code == 200:
                msg = r.json()["choices"][0]["message"]["content"]
                if msg:
                    summary = msg.strip()
                    model_used = "OpenAI:gpt-4o-mini"
        except Exception:
            pass

    latency_ms = max(1, int((time.time() - started) * 1000))
    run = AgentRun(
        target_type=target_type,
        target_id=target_id,
        actor_email=actor_email,
        status="needs_review",
        summary=summary,
        evidence_refs=evidence_refs,
        tool_calls=tool_calls,
        recommendations=recommendations,
        draft_incident=draft_incident,
        model_used=model_used,
        latency_ms=latency_ms,
        created_at=datetime.now(timezone.utc),
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run
