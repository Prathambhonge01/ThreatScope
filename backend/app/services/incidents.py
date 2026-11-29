import csv
import io
import json
from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session

from ..models import (
    AgentRun,
    Alert,
    DetectionRule,
    IPIntelligence,
    Incident,
    IncidentEvent,
    SecurityEvent,
)
from ..schemas import AgentRunOut, AlertOut, IncidentOut, SecurityEventOut


def fetch_incident_detail(db: Session, incident_id: int) -> dict[str, Any] | None:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        return None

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


def build_single_incident_markdown(detail: dict[str, Any]) -> str:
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
    return "\n".join(lines)


def build_executive_summary(db: Session) -> dict[str, Any]:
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
    blocked = sum(1 for e in events if e.response_status == "verified_blocked")
    resolved_inc = sum(1 for i in incidents if i.status in ("contained", "resolved"))

    rules_summary = [
        {
            "code": r.code,
            "name": r.name,
            "severity": r.severity,
            "is_enabled": r.is_enabled,
            "version": r.version,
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


def export_executive_report_payload(db: Session, fmt: str) -> tuple[str, str, str]:
    summary = build_executive_summary(db)
    m = summary["metrics"]

    if fmt == "json":
        return (
            json.dumps(summary, indent=2, default=str),
            "application/json",
            "threatscope-security-report.json",
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "ID",
            "Event UID",
            "Timestamp",
            "Source IP",
            "Destination IP",
            "Hostname",
            "Source System",
            "Origin",
            "Parse Status",
            "Country",
            "Event Type",
            "Username",
            "Endpoint",
            "Severity",
            "Risk Score",
            "Detection Status",
            "Response Status",
            "Rule Triggered",
        ])
        for ev in db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).limit(500).all():
            writer.writerow([
                ev.id,
                ev.event_uid,
                ev.timestamp.isoformat(),
                ev.source_ip,
                ev.destination_ip,
                ev.hostname,
                ev.source_system,
                ev.data_origin,
                ev.parse_status,
                ev.country,
                ev.event_type,
                ev.username,
                ev.endpoint,
                ev.severity,
                ev.risk_score,
                ev.detection_status,
                ev.response_status,
                ev.rule_triggered,
            ])
        return (buf.getvalue(), "text/csv", "threatscope-events-export.csv")

    lines = [
        "# ThreatScope Executive Security Posture Report",
        f"**Generated:** {summary['generated_at']}",
        "",
        "## 1. Executive Telemetry & Severity Summary",
        f"- **Total Security Events:** {m['total_events']}",
        f"- **Severity Breakdown:** {m['critical_events']} Critical | {m['high_events']} High | {m['medium_events']} Medium | {m['low_events']} Low",
        f"- **Verified Containment Blocks:** {m['blocked_threats']}",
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

    return ("\n".join(lines), "text/markdown", "threatscope-executive-report.md")

