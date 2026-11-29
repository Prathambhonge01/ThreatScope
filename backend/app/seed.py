import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from sqlalchemy.orm import Session

from .auth import hash_password
from .models import (
    AuditLog,
    DetectionRule,
    IPIntelligence,
    SecurityEvent,
    User,
)
from .services.enrichment import (
    classify_from_real_feeds as _classify_from_real_feeds,
    load_geo_cache,
    load_real_threat_feeds,
)
from .services.ingestion import analyze_and_ingest_event
from .services.normalization import parse_and_normalize_logs
from .services.retention import seed_retention_policies

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

DEFAULT_DETECTION_RULES = [
    {
        "code": "brute-force-login",
        "name": "Brute-Force Authentication Attempt",
        "rule_type": "brute_force",
        "description": "Detects repeated failed authentication attempts from a single source IP within a short window.",
        "condition_summary": ">= 4 failed logins from 1 IP within 15m",
        "threshold": 4,
        "window_minutes": 15,
        "severity": "high",
        "is_enabled": True,
    },
    {
        "code": "password-spraying",
        "name": "Multi-Account Password Spraying",
        "rule_type": "password_spray",
        "description": "Flags failed login attempts targeting multiple distinct user accounts from the same source.",
        "condition_summary": ">= 3 distinct usernames targeted in 15m",
        "threshold": 3,
        "window_minutes": 15,
        "severity": "high",
        "is_enabled": True,
    },
    {
        "code": "port-scanning",
        "name": "Perimeter Port Sweep",
        "rule_type": "port_scan",
        "description": "Identifies rapid SSH/TCP connection drops and port probing against perimeter services.",
        "condition_summary": "port_scan telemetry or >= 5 distinct port probes",
        "threshold": 5,
        "window_minutes": 10,
        "severity": "high",
        "is_enabled": True,
    },
    {
        "code": "suspicious-http",
        "name": "Suspicious HTTP / SQLi / XSS Pattern",
        "rule_type": "http_pattern",
        "description": "Detects SQL injection, path traversal, or XSS signatures in HTTP request paths.",
        "condition_summary": "URI matches SQLi / XSS / traversal signatures",
        "threshold": 1,
        "window_minutes": 5,
        "severity": "high",
        "is_enabled": True,
    },
    {
        "code": "privilege-escalation",
        "name": "Unauthorized Privilege Escalation",
        "rule_type": "privilege_escalation",
        "description": "Flags unexpected admin/root privilege targeting or Windows EventID 4672 anomalies.",
        "condition_summary": "privilege_escalation event or root/admin targeting",
        "threshold": 1,
        "window_minutes": 15,
        "severity": "critical",
        "is_enabled": True,
    },
    {
        "code": "unusual-login",
        "name": "Unusual Login / Break-in Anomaly",
        "rule_type": "unusual_login",
        "description": "Detects anomalous reverse-DNS break-in warnings or unfamiliar access patterns.",
        "condition_summary": "anomalous_access or reverse-DNS break-in warning",
        "threshold": 1,
        "window_minutes": 30,
        "severity": "medium",
        "is_enabled": True,
    },
    {
        "code": "malware-c2-indicator",
        "name": "Malware C2 Callback Indicator",
        "rule_type": "malware_callback",
        "description": "Detects outbound beacon signatures or matches against Abuse.ch Feodo Tracker C2 feeds.",
        "condition_summary": "malware_callback event or Feodo C2 IOC match",
        "threshold": 1,
        "window_minutes": 15,
        "severity": "critical",
        "is_enabled": True,
    },
]


def seed_detection_rules(db: Session) -> None:
    if db.query(DetectionRule).count() > 0:
        return
    for r in DEFAULT_DETECTION_RULES:
        db.add(DetectionRule(**r))
    db.commit()


def _seed_real_threat_intel(db: Session) -> None:
    if db.query(IPIntelligence).count() > 0:
        return
    feeds = load_real_threat_feeds()
    geo_cache = load_geo_cache()
    now = datetime.now(timezone.utc)

    # Seed top verified IPs from real feeds + real GeoIP cache
    seed_ips = list(dict.fromkeys(
        list(feeds.get("feodo_tracker_c2", set()))[:5]
        + list(feeds.get("blocklist_de_ssh", set()))[:10]
        + list(feeds.get("emerging_threats_compromised", set()))[:10]
        + list(geo_cache.keys())[:20]
    ))

    for ip in seed_ips:
        if db.query(IPIntelligence).filter(IPIntelligence.ip_address == ip).first():
            continue
        info = _classify_from_real_feeds(ip, feeds)
        geo = geo_cache.get(ip, {
            "country": "Unknown",
            "country_code": "XX",
            "city": "Unknown",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "External ISP",
            "asn": "AS0000",
        })
        db.add(
            IPIntelligence(
                ip_address=ip,
                reputation_score=info["reputation_score"],
                threat_category=info["threat_category"],
                is_malicious=info["is_malicious"],
                isp=geo["isp"],
                asn=geo["asn"],
                country=geo["country"],
                country_code=geo["country_code"],
                city=geo["city"],
                latitude=geo["latitude"],
                longitude=geo["longitude"],
                abuse_reports=info["abuse_reports"],
                source=info["source"],
                tags=info["tags"],
                last_seen=now,
                updated_at=now,
            )
        )
    db.commit()


async def ingest_real_dataset_batch(
    db: Session,
    dataset: str = "openssh",
    offset: int = 0,
    limit: int = 40,
) -> dict:
    """Parses real Loghub OpenSSH or Linux logs through the normalization & detection pipeline."""
    file_map = {
        "openssh": ("openssh_2k.log", "openssh-linux"),
        "linux": ("linux_2k.log", "linux-pam"),
    }
    filename, default_sys = file_map.get(dataset, ("openssh_2k.log", "openssh-linux"))
    path = DATA_DIR / filename
    if not path.exists():
        return {"processed": 0, "alerts_generated": 0, "incidents_created": 0}

    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    slice_lines = lines[offset : offset + max(limit * 8, 250)]
    normalized = parse_and_normalize_logs(
        "\n".join(slice_lines),
        fmt="syslog",
        source_system=default_sys,
        data_origin="historical",
    )[:limit]

    now = datetime.now(timezone.utc)
    alerts_count = 0
    incidents_count = 0
    events = []

    for idx, row in enumerate(normalized):
        # Spread chronologically over the recent window when seeding initial baseline
        ts = now - timedelta(minutes=max(1, (len(normalized) - idx) * 6)) if offset == 0 else now
        res = await analyze_and_ingest_event(
            db=db,
            source_ip=row["source_ip"],
            destination_ip=row["destination_ip"],
            hostname=row.get("hostname", ""),
            source_system=row["source_system"],
            data_origin=row.get("data_origin", "historical"),
            parse_status=row.get("parse_status", "parsed"),
            parse_error=row.get("parse_error", ""),
            event_type=row["event_type"],
            username=row["username"],
            endpoint=row["endpoint"],
            description=row["description"],
            raw_payload=row["raw_payload"],
            event_timestamp=ts,
        )
        events.append(res["event"])
        if res["alert"]:
            alerts_count += 1
        if res["incident"]:
            incidents_count += 1

    return {
        "dataset": dataset,
        "processed": len(events),
        "alerts_generated": alerts_count,
        "incidents_created": incidents_count,
        "events": events,
    }


async def seed_database_async(db: Session) -> None:
    """Initializes ThreatScope with RBAC accounts, detection rules, retention policies, real threat feeds, and real Loghub telemetry."""
    seed_detection_rules(db)
    seed_retention_policies(db)

    if db.query(User).count() == 0:
        now = datetime.now(timezone.utc)
        db.add_all([
            User(
                email="admin@threatscope.io",
                full_name="Elena Vance",
                hashed_password=hash_password("ThreatAdmin!2026"),
                role="admin",
                department="CISO Office",
                is_active=True,
                last_login=now,
            ),
            User(
                email="analyst@threatscope.io",
                full_name="Alex Rivera",
                hashed_password=hash_password("SocAnalyst!2026"),
                role="analyst",
                department="Tier-2 SOC Response",
                is_active=True,
                last_login=now,
            ),
            User(
                email="viewer@threatscope.io",
                full_name="Marcus Chen",
                hashed_password=hash_password("SecViewer!2026"),
                role="viewer",
                department="Compliance & Risk",
                is_active=True,
                last_login=now,
            ),
        ])
        db.commit()

    _seed_real_threat_intel(db)

    if db.query(SecurityEvent).count() == 0:
        r1 = await ingest_real_dataset_batch(db, dataset="openssh", offset=0, limit=50)
        r2 = await ingest_real_dataset_batch(db, dataset="linux", offset=0, limit=25)
        db.add(
            AuditLog(
                actor_email="system@threatscope.io",
                actor_role="system",
                action="REAL_DATASET_INGEST",
                resource_type="dataset",
                resource_id="loghub-openssh+linux",
                details=(
                    f"Ingested real Loghub datasets (openssh={r1['processed']}, linux={r2['processed']}) "
                    f"and synced live Abuse.ch/Blocklist.de/EmergingThreats feeds."
                ),
                ip_address="127.0.0.1",
            )
        )
        db.commit()
