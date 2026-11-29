from __future__ import annotations

from collections import defaultdict
from typing import Any, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..auth import get_current_user
from ..database import get_db
from ..models import Alert, DetectionRule, Incident, IPIntelligence, SecurityEvent, User
from ..services.runbooks import MITRE_DEFINITIONS

router = APIRouter(tags=["Threat Intelligence & Investigation Workspaces"])

_CRIT_HIGH = SecurityEvent.severity.in_(("critical", "high"))


def _asset_key_expr():
    """Asset identity: hostname, else destination IP, else source system (empty strings ignored)."""
    return func.coalesce(
        func.nullif(SecurityEvent.hostname, ""),
        func.nullif(SecurityEvent.destination_ip, ""),
        func.nullif(SecurityEvent.source_system, ""),
    )


@router.get("/api/intel/geo")
def get_geo_intel_regions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate approximate geographic origins in SQL. Coordinates are the mean of recorded event coordinates."""
    rows = (
        db.query(
            SecurityEvent.country_code,
            func.max(SecurityEvent.country),
            func.count(SecurityEvent.id),
            func.sum(case((_CRIT_HIGH, 1), else_=0)),
            func.avg(SecurityEvent.latitude),
            func.avg(SecurityEvent.longitude),
            func.max(SecurityEvent.risk_score),
        )
        .filter(SecurityEvent.country_code.isnot(None), SecurityEvent.country_code != "XX")
        .group_by(SecurityEvent.country_code)
        .order_by(func.count(SecurityEvent.id).desc())
        .all()
    )
    return [
        {
            "country": country or "",
            "country_code": code,
            "count": int(count),
            "critical": int(crit or 0),
            "lat": float(lat or 0.0),
            "lon": float(lon or 0.0),
            "max_risk": int(max_risk or 0),
        }
        for code, country, count, crit, lat, lon, max_risk in rows
    ]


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


_TECHNIQUE_EVENT_TYPES: dict[str, tuple[str, ...]] = {
    "T1110": ("failed_login", "brute_force"),
    "T1068": ("privilege_escalation",),
    "T1190": ("anomalous_access",),
    "T1106": ("api_abuse",),
    "T1046": ("port_scan",),
    "T1071": ("malware_callback", "malware_beacon"),
}


def _covering_rules(tech_id: str, rules: list[DetectionRule]) -> list[str]:
    out = []
    for r in rules:
        if not r.is_enabled:
            continue
        name = r.name.lower()
        if (
            (tech_id == "T1110" and "brute" in r.rule_type.lower())
            or (tech_id == "T1078" and "compromise" in name)
            or (tech_id == "T1190" and ("http" in name or "sql" in name or "anomal" in name))
            or (tech_id == "T1046" and "scan" in name)
            or (tech_id == "T1071" and ("malware" in name or "c2" in name))
            or (tech_id == "T1068" and "privilege" in name)
        ):
            out.append(r.name)
    return out


@router.get("/api/mitre/matrix")
def get_mitre_attack_matrix(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Map recorded telemetry and enabled detection rules to MITRE ATT&CK, using SQL aggregation."""
    rules = db.query(DetectionRule).all()

    type_stats = {
        etype: (int(cnt), int(max_risk or 0), last_ts)
        for etype, cnt, max_risk, last_ts in db.query(
            SecurityEvent.event_type,
            func.count(SecurityEvent.id),
            func.max(SecurityEvent.risk_score),
            func.max(SecurityEvent.timestamp),
        )
        .group_by(SecurityEvent.event_type)
        .all()
    }

    failed_ips = select(SecurityEvent.source_ip).where(SecurityEvent.event_type == "failed_login").distinct()

    def recent_ips(*conditions: Any) -> list[str]:
        """Up to 5 distinct source IPs among the 200 most recent matching events (index-friendly, no full group-by)."""
        rows = (
            db.query(SecurityEvent.source_ip)
            .filter(*conditions)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(200)
            .all()
        )
        seen: list[str] = []
        for (ip,) in rows:
            if ip not in seen:
                seen.append(ip)
            if len(seen) == 5:
                break
        return seen

    techniques: list[dict[str, Any]] = []
    for tech_id, meta in MITRE_DEFINITIONS.items():
        if tech_id == "T1078":
            # Successful logins from IPs that previously produced failed logins.
            cond = (SecurityEvent.event_type == "successful_login", SecurityEvent.source_ip.in_(failed_ips))
            count, max_risk, last_ts = db.query(
                func.count(SecurityEvent.id),
                func.max(SecurityEvent.risk_score),
                func.max(SecurityEvent.timestamp),
            ).filter(*cond).one()
            count, max_risk = int(count or 0), int(max_risk or 0)
            ips = recent_ips(*cond) if count else []
        else:
            types = _TECHNIQUE_EVENT_TYPES.get(tech_id, ())
            stats = [type_stats[t] for t in types if t in type_stats]
            count = sum(s[0] for s in stats)
            max_risk = max((s[1] for s in stats), default=0)
            last_ts = max((s[2] for s in stats if s[2] is not None), default=None)
            ips = recent_ips(SecurityEvent.event_type.in_(types)) if count else []

        techniques.append(
            {
                "technique_id": tech_id,
                "tactic": meta["tactic"],
                "name": meta["name"],
                "observed_events": count,
                "max_risk": max_risk,
                "source_ips": ips,
                "covered_by_rules": _covering_rules(tech_id, rules),
                "last_seen": last_ts.isoformat() if last_ts else None,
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
    """Inventory monitored assets via grouped SQL queries (no per-event object loading)."""
    key = _asset_key_expr()

    base_rows = (
        db.query(
            key.label("asset"),
            func.max(SecurityEvent.destination_ip),
            func.count(SecurityEvent.id),
            func.sum(case((_CRIT_HIGH, 1), else_=0)),
            func.max(SecurityEvent.risk_score),
            func.max(SecurityEvent.timestamp),
            func.count(func.distinct(func.nullif(SecurityEvent.endpoint, ""))),
        )
        .group_by(key)
        .all()
    )

    vectors: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for asset, etype, cnt in (
        db.query(key, SecurityEvent.event_type, func.count(SecurityEvent.id))
        .group_by(key, SecurityEvent.event_type)
        .all()
    ):
        vectors[asset].append((etype, int(cnt)))

    systems: dict[str, set[str]] = defaultdict(set)
    for asset, sys_name in db.query(key, SecurityEvent.source_system).distinct().all():
        if sys_name:
            systems[asset].add(sys_name)

    alert_counts = {
        asset: int(cnt)
        for asset, cnt in db.query(key, func.count(Alert.id))
        .select_from(Alert)
        .join(SecurityEvent, SecurityEvent.id == Alert.event_id)
        .group_by(key)
        .all()
    }

    incident_counts: dict[str, int] = defaultdict(int)
    for (assets_list,) in db.query(Incident.affected_assets).all():
        for asset in assets_list or []:
            incident_counts[asset] += 1

    assets = []
    for asset, dest_ip, cnt, crit, max_risk, last_ts, endpoints in base_rows:
        if not asset:
            continue
        top = sorted(vectors.get(asset, []), key=lambda v: v[1], reverse=True)[:3]
        assets.append(
            {
                "asset_name": asset,
                "destination_ip": dest_ip or "",
                "source_systems": sorted(systems.get(asset, set())),
                "event_count": int(cnt),
                "critical_high_count": int(crit or 0),
                "alert_count": alert_counts.get(asset, 0),
                "incident_count": incident_counts.get(asset, 0),
                "max_risk": int(max_risk or 0),
                "last_seen": last_ts.isoformat() if last_ts else "",
                "top_vectors": [v[0] for v in top],
                "endpoints_count": int(endpoints or 0),
            }
        )

    assets.sort(key=lambda a: (a["max_risk"], a["event_count"]), reverse=True)
    return assets


@router.get("/api/collectors")
def list_telemetry_collectors(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Aggregate collector (source_system) health and parser status via grouped SQL."""
    base_rows = (
        db.query(
            SecurityEvent.source_system,
            func.count(SecurityEvent.id),
            func.max(SecurityEvent.timestamp),
            func.count(func.distinct(func.nullif(SecurityEvent.hostname, ""))),
        )
        .group_by(SecurityEvent.source_system)
        .all()
    )

    parse_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"parsed": 0, "partial": 0, "failed": 0})
    for sys_name, status, cnt in (
        db.query(SecurityEvent.source_system, SecurityEvent.parse_status, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.source_system, SecurityEvent.parse_status)
        .all()
    ):
        bucket = status if status in ("parsed", "partial") else "failed"
        parse_counts[sys_name][bucket] += int(cnt)

    origins: dict[str, dict[str, int]] = defaultdict(dict)
    for sys_name, origin, cnt in (
        db.query(SecurityEvent.source_system, SecurityEvent.data_origin, func.count(SecurityEvent.id))
        .group_by(SecurityEvent.source_system, SecurityEvent.data_origin)
        .all()
    ):
        origins[sys_name][origin] = int(cnt)

    collectors = []
    for sys_name, total, last_ts, hosts in base_rows:
        name = sys_name or "unknown-collector"
        pc = parse_counts[sys_name]
        total = int(total)
        parse_success_pct = round((pc["parsed"] / max(total, 1)) * 100, 1)
        status = "degraded" if pc["failed"] > 0 or parse_success_pct < 85 else "operational"
        collectors.append(
            {
                "collector": name,
                "status": status,
                "total_events": total,
                "parsed_count": pc["parsed"],
                "partial_count": pc["partial"],
                "failed_count": pc["failed"],
                "parse_success_pct": parse_success_pct,
                "origins": origins.get(sys_name, {}),
                "hosts_monitored": int(hosts or 0),
                "last_event_at": last_ts.isoformat() if last_ts else "",
            }
        )

    collectors.sort(key=lambda c: c["total_events"], reverse=True)
    return collectors
