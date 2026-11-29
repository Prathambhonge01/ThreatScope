from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ..auth import get_current_user
from ..database import get_db
from ..models import Alert, DetectionRule, Incident, IPIntelligence, SecurityEvent, User
from ..services.runbooks import MITRE_DEFINITIONS

router = APIRouter(tags=["Threat Intelligence & Investigation Workspaces"])


@router.get("/api/intel/geo")
def get_geo_intel_regions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate approximate geographic origins from recorded security telemetry."""
    events = db.query(SecurityEvent).all()
    geo_map: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "country": "",
            "country_code": "",
            "count": 0,
            "critical": 0,
            "lat": 0.0,
            "lon": 0.0,
            "max_risk": 0,
        }
    )
    for ev in events:
        if not ev.country_code or ev.country_code == "XX":
            continue
        entry = geo_map[ev.country_code]
        entry["country"] = ev.country
        entry["country_code"] = ev.country_code
        entry["count"] += 1
        if ev.severity in ("critical", "high"):
            entry["critical"] += 1
        entry["lat"] = ev.latitude
        entry["lon"] = ev.longitude
        entry["max_risk"] = max(entry["max_risk"], ev.risk_score)

    return sorted(geo_map.values(), key=lambda x: x["count"], reverse=True)


@router.get("/api/hunting/graph")
def get_hunting_correlation_graph(
    source_ip: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=10, le=300),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Build an entity correlation graph (Source IP -> User / Endpoint / Host) from real events."""
    q = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc())
    if source_ip:
        q = q.filter(SecurityEvent.source_ip == source_ip.strip())
    events = q.limit(limit).all()

    intel_map = {row.ip_address: row for row in db.query(IPIntelligence).all()}

    nodes: dict[str, dict[str, Any]] = {}
    edge_counts: dict[tuple[str, str, str], dict[str, Any]] = {}

    def ensure_node(node_id: str, node_type: str, label: str, risk: int = 0, extra: Optional[dict] = None) -> None:
        if node_id not in nodes:
            nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "label": label,
                "count": 0,
                "max_risk": risk,
                **(extra or {}),
            }
        nodes[node_id]["count"] += 1
        nodes[node_id]["max_risk"] = max(nodes[node_id]["max_risk"], risk)

    def add_edge(src: str, dst: str, relation: str, risk: int) -> None:
        key = (src, dst, relation)
        if key not in edge_counts:
            edge_counts[key] = {
                "source": src,
                "target": dst,
                "relation": relation,
                "count": 0,
                "max_risk": risk,
            }
        edge_counts[key]["count"] += 1
        edge_counts[key]["max_risk"] = max(edge_counts[key]["max_risk"], risk)

    for ev in events:
        ip_node = f"ip:{ev.source_ip}"
        intel = intel_map.get(ev.source_ip)
        ensure_node(
            ip_node,
            "ip",
            ev.source_ip,
            risk=max(ev.risk_score, intel.reputation_score if intel else 0),
            extra={
                "is_malicious": bool(intel and intel.is_malicious),
                "country": intel.country if intel else ev.country,
            },
        )

        if ev.endpoint:
            ep_node = f"endpoint:{ev.endpoint}"
            ensure_node(ep_node, "endpoint", ev.endpoint, risk=ev.risk_score)
            add_edge(ip_node, ep_node, ev.event_type, ev.risk_score)

        if ev.username and ev.username != "unknown":
            user_node = f"user:{ev.username}"
            ensure_node(user_node, "user", ev.username, risk=ev.risk_score)
            add_edge(ip_node, user_node, "targets_user", ev.risk_score)

        host_label = ev.hostname or ev.destination_ip
        if host_label:
            host_node = f"host:{host_label}"
            ensure_node(host_node, "host", host_label, risk=ev.risk_score)
            add_edge(ip_node, host_node, "touches_host", ev.risk_score)

    node_list = sorted(nodes.values(), key=lambda n: (n["max_risk"], n["count"]), reverse=True)[:48]
    kept_ids = {n["id"] for n in node_list}
    edge_list = [
        e for e in edge_counts.values() if e["source"] in kept_ids and e["target"] in kept_ids
    ]

    return {
        "nodes": node_list,
        "edges": edge_list,
        "summary": {
            "events_analyzed": len(events),
            "unique_ips": sum(1 for n in node_list if n["type"] == "ip"),
            "unique_users": sum(1 for n in node_list if n["type"] == "user"),
            "unique_endpoints": sum(1 for n in node_list if n["type"] == "endpoint"),
            "unique_hosts": sum(1 for n in node_list if n["type"] == "host"),
        },
    }


@router.get("/api/mitre/matrix")
def get_mitre_attack_matrix(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Map real recorded telemetry and enabled detection rules to MITRE ATT&CK tactics & techniques."""
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    rules = db.query(DetectionRule).all()

    technique_event_types: dict[str, set[str]] = {
        "T1110": {"failed_login", "brute_force"},
        "T1078": {"successful_login"},
        "T1068": {"privilege_escalation"},
        "T1190": {"anomalous_access"},
        "T1106": {"api_abuse"},
        "T1046": {"port_scan"},
        "T1071": {"malware_callback", "malware_beacon"},
    }

    # Pre-check IPs that had both failed_login and successful_login for T1078
    ip_types: dict[str, set[str]] = defaultdict(set)
    for ev in events:
        ip_types[ev.source_ip].add(ev.event_type)
    post_failure_ips = {
        ip for ip, etypes in ip_types.items() if "failed_login" in etypes and "successful_login" in etypes
    }

    techniques: list[dict[str, Any]] = []
    for tech_id, meta in MITRE_DEFINITIONS.items():
        if tech_id == "T1078":
            matched = [
                e for e in events if e.event_type == "successful_login" and e.source_ip in post_failure_ips
            ]
        else:
            types = technique_event_types.get(tech_id, set())
            matched = [e for e in events if e.event_type in types]

        covered_rules = [
            r.name
            for r in rules
            if r.is_enabled
            and (
                (tech_id == "T1110" and "brute" in r.rule_type.lower())
                or (tech_id == "T1078" and "compromise" in r.name.lower())
                or (tech_id == "T1190" and ("http" in r.name.lower() or "sql" in r.name.lower() or "anomal" in r.name.lower()))
                or (tech_id == "T1046" and "scan" in r.name.lower())
                or (tech_id == "T1071" and ("malware" in r.name.lower() or "c2" in r.name.lower()))
                or (tech_id == "T1068" and "privilege" in r.name.lower())
            )
        ]

        techniques.append(
            {
                "technique_id": tech_id,
                "tactic": meta["tactic"],
                "name": meta["name"],
                "observed_events": len(matched),
                "max_risk": max((e.risk_score for e in matched), default=0),
                "source_ips": sorted({e.source_ip for e in matched})[:5],
                "covered_by_rules": covered_rules,
                "last_seen": matched[0].timestamp.isoformat() if matched else None,
            }
        )

    return {
        "techniques": techniques,
        "total_observed_hits": sum(t["observed_events"] for t in techniques),
        "active_techniques": sum(1 for t in techniques if t["observed_events"] > 0),
    }


@router.get("/api/assets")
def list_monitored_assets(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Inventory monitored assets observed across normalized telemetry, alerts, and incidents."""
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    alerts = db.query(Alert).all()
    incidents = db.query(Incident).all()

    alert_by_event = defaultdict(int)
    for al in alerts:
        if al.event_id:
            alert_by_event[al.event_id] += 1

    asset_map: dict[str, dict[str, Any]] = {}
    for ev in events:
        asset_key = ev.hostname or ev.destination_ip or ev.source_system
        if not asset_key:
            continue
        if asset_key not in asset_map:
            asset_map[asset_key] = {
                "asset_name": asset_key,
                "destination_ip": ev.destination_ip,
                "source_systems": set(),
                "event_count": 0,
                "critical_high_count": 0,
                "alert_count": 0,
                "incident_count": 0,
                "max_risk": 0,
                "last_seen": ev.timestamp.isoformat(),
                "vector_counts": Counter(),
                "endpoints": set(),
            }
        entry = asset_map[asset_key]
        entry["source_systems"].add(ev.source_system)
        entry["event_count"] += 1
        if ev.severity in ("critical", "high"):
            entry["critical_high_count"] += 1
        entry["alert_count"] += alert_by_event.get(ev.id, 0)
        entry["max_risk"] = max(entry["max_risk"], ev.risk_score)
        entry["vector_counts"][ev.event_type] += 1
        if ev.endpoint:
            entry["endpoints"].add(ev.endpoint)

    for inc in incidents:
        for asset in inc.affected_assets or []:
            if asset in asset_map:
                asset_map[asset]["incident_count"] += 1

    assets = []
    for item in asset_map.values():
        assets.append(
            {
                "asset_name": item["asset_name"],
                "destination_ip": item["destination_ip"],
                "source_systems": sorted(item["source_systems"]),
                "event_count": item["event_count"],
                "critical_high_count": item["critical_high_count"],
                "alert_count": item["alert_count"],
                "incident_count": item["incident_count"],
                "max_risk": item["max_risk"],
                "last_seen": item["last_seen"],
                "top_vectors": [k for k, _ in item["vector_counts"].most_common(3)],
                "endpoints_count": len(item["endpoints"]),
            }
        )

    assets.sort(key=lambda a: (a["max_risk"], a["event_count"]), reverse=True)
    return assets


@router.get("/api/collectors")
def list_telemetry_collectors(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate real telemetry collector/source_system health and parser status."""
    events = db.query(SecurityEvent).order_by(SecurityEvent.timestamp.desc()).all()
    grouped: dict[str, dict[str, Any]] = {}

    for ev in events:
        sys_name = ev.source_system or "unknown-collector"
        if sys_name not in grouped:
            grouped[sys_name] = {
                "collector": sys_name,
                "total_events": 0,
                "parsed_count": 0,
                "partial_count": 0,
                "failed_count": 0,
                "origins": Counter(),
                "last_event_at": ev.timestamp.isoformat(),
                "unique_hosts": set(),
            }
        g = grouped[sys_name]
        g["total_events"] += 1
        if ev.parse_status == "parsed":
            g["parsed_count"] += 1
        elif ev.parse_status == "partial":
            g["partial_count"] += 1
        else:
            g["failed_count"] += 1
        g["origins"][ev.data_origin] += 1
        if ev.hostname:
            g["unique_hosts"].add(ev.hostname)

    collectors = []
    for g in grouped.values():
        total = max(g["total_events"], 1)
        parse_success_pct = round((g["parsed_count"] / total) * 100, 1)
        status = "degraded" if g["failed_count"] > 0 or parse_success_pct < 85 else "operational"
        collectors.append(
            {
                "collector": g["collector"],
                "status": status,
                "total_events": g["total_events"],
                "parsed_count": g["parsed_count"],
                "partial_count": g["partial_count"],
                "failed_count": g["failed_count"],
                "parse_success_pct": parse_success_pct,
                "origins": dict(g["origins"]),
                "hosts_monitored": len(g["unique_hosts"]),
                "last_event_at": g["last_event_at"],
            }
        )

    collectors.sort(key=lambda c: c["total_events"], reverse=True)
    return collectors

