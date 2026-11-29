import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
import httpx
from sqlalchemy.orm import Session

from .config import get_settings
from .models import (
    Alert,
    DetectionRule,
    IPIntelligence,
    Incident,
    IncidentEvent,
    SecurityEvent,
)
from .normalization import SUSPICIOUS_HTTP_RE

settings = get_settings()
DATA_DIR = Path(__file__).resolve().parent.parent / "data"
FEEDS_FILE = DATA_DIR / "threat_feeds.json"
GEO_CACHE_FILE = DATA_DIR / "real_geo_cache.json"

BASE_EVENT_SCORES = {
    "successful_login": 10,
    "failed_login": 34,
    "anomalous_access": 54,
    "port_scan": 64,
    "api_abuse": 66,
    "privilege_escalation": 84,
    "malware_callback": 90,
}


def load_real_threat_feeds() -> dict[str, set[str]]:
    if not FEEDS_FILE.exists():
        return {"blocklist_de_ssh": set(), "feodo_tracker_c2": set(), "emerging_threats_compromised": set()}
    try:
        raw = json.loads(FEEDS_FILE.read_text(encoding="utf-8"))
        return {
            "blocklist_de_ssh": set(raw.get("blocklist_de_ssh", [])),
            "feodo_tracker_c2": set(raw.get("feodo_tracker_c2", [])),
            "emerging_threats_compromised": set(raw.get("emerging_threats_compromised", [])),
        }
    except Exception:
        return {"blocklist_de_ssh": set(), "feodo_tracker_c2": set(), "emerging_threats_compromised": set()}


def load_geo_cache() -> dict[str, dict[str, Any]]:
    if not GEO_CACHE_FILE.exists():
        return {}
    try:
        return json.loads(GEO_CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {}


async def sync_live_threat_feeds() -> dict[str, Any]:
    """Fetches real public threat intelligence feeds over HTTPS and updates threat_feeds.json."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    feeds: dict[str, list[str]] = {
        "blocklist_de_ssh": [],
        "feodo_tracker_c2": [],
        "emerging_threats_compromised": [],
    }
    sources = [
        ("blocklist_de_ssh", "https://lists.blocklist.de/lists/ssh.txt", 120),
        ("feodo_tracker_c2", "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", 100),
        ("emerging_threats_compromised", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", 120),
    ]
    async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
        for key, url, cap in sources:
            try:
                r = await client.get(url)
                if r.status_code == 200:
                    ips = [
                        line.strip()
                        for line in r.text.splitlines()
                        if line.strip() and not line.startswith("#")
                    ]
                    feeds[key] = ips[:cap]
            except Exception:
                pass

    # Preserve existing feed entries if any remote source failed temporarily
    if FEEDS_FILE.exists():
        try:
            old = json.loads(FEEDS_FILE.read_text(encoding="utf-8"))
            for key in feeds:
                if not feeds[key] and old.get(key):
                    feeds[key] = old[key]
        except Exception:
            pass

    try:
        FEEDS_FILE.write_text(json.dumps(feeds, indent=2), encoding="utf-8")
    except OSError:
        pass
    return {
        "blocklist_de_ssh": len(feeds["blocklist_de_ssh"]),
        "feodo_tracker_c2": len(feeds["feodo_tracker_c2"]),
        "emerging_threats_compromised": len(feeds["emerging_threats_compromised"]),
    }


def is_public_routable_ip(ip_address: str) -> bool:
    """Returns True only if ip_address is a valid global/public IP (blocks SSRF to RFC1918/link-local/loopback)."""
    try:
        ip_obj = ipaddress.ip_address(ip_address.strip())
    except ValueError:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


async def _resolve_real_geo(ip_address: str) -> dict[str, Any]:
    if not is_public_routable_ip(ip_address):
        return {
            "country": "Internal / Reserved Network",
            "country_code": "INT",
            "city": "Non-Routable Scope",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "Private / Reserved IP Space",
            "asn": "AS64512",
        }

    cache = load_geo_cache()
    if ip_address in cache:
        return cache[ip_address]

    if not settings.ENABLE_EXTERNAL_ENRICHMENT:
        return {
            "country": "Unknown",
            "country_code": "XX",
            "city": "Unknown",
            "latitude": 0.0,
            "longitude": 0.0,
            "isp": "External Lookup Disabled",
            "asn": "AS0000",
        }

    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(f"http://ip-api.com/json/{ip_address}")
        if r.status_code == 200 and r.json().get("status") == "success":
            item = r.json()
            resolved = {
                "country": item.get("country", "Unknown"),
                "country_code": item.get("countryCode", "XX"),
                "city": item.get("city", "Unknown"),
                "latitude": float(item.get("lat", 0.0)),
                "longitude": float(item.get("lon", 0.0)),
                "isp": item.get("isp", "Unknown ISP"),
                "asn": (item.get("as") or "AS0000").split()[0],
            }
            cache[ip_address] = resolved
            try:
                GEO_CACHE_FILE.write_text(json.dumps(cache, indent=2), encoding="utf-8")
            except OSError:
                pass
            return resolved
    except Exception:
        pass

    return {
        "country": "Unknown",
        "country_code": "XX",
        "city": "Unknown",
        "latitude": 0.0,
        "longitude": 0.0,
        "isp": "Unresolved ISP",
        "asn": "AS0000",
    }


def _classify_from_real_feeds(ip_address: str, feeds: dict[str, set[str]]) -> dict[str, Any]:
    tags: list[str] = []
    sources: list[str] = []
    score = 8
    category = "Unlisted / Benign"
    is_malicious = False
    reports = 0

    if ip_address in feeds.get("feodo_tracker_c2", set()):
        tags.extend(["botnet-c2", "feodo-tracker"])
        sources.append("Abuse.ch Feodo Tracker")
        score = max(score, 96)
        category = "Botnet C2 Infrastructure"
        is_malicious = True
        reports += 120

    if ip_address in feeds.get("blocklist_de_ssh", set()):
        tags.extend(["ssh-attacker", "blocklist-de"])
        sources.append("Blocklist.de SSH")
        score = max(score, 88)
        if category == "Unlisted / Benign":
            category = "SSH Brute-Force Attacker"
        is_malicious = True
        reports += 65

    if ip_address in feeds.get("emerging_threats_compromised", set()):
        tags.extend(["compromised-host", "emerging-threats"])
        sources.append("Emerging Threats")
        score = max(score, 84)
        if category == "Unlisted / Benign":
            category = "Compromised External Host"
        is_malicious = True
        reports += 45

    return {
        "reputation_score": score,
        "threat_category": category,
        "is_malicious": is_malicious,
        "abuse_reports": reports,
        "tags": tags,
        "source": " + ".join(sources) if sources else "GeoIP + Log Correlation",
    }


async def enrich_ip_intelligence(
    db: Session,
    ip_address: str,
    enrich_external: bool = True,
) -> IPIntelligence:
    existing = db.query(IPIntelligence).filter(IPIntelligence.ip_address == ip_address).first()
    if existing and not enrich_external:
        return existing

    feeds = load_real_threat_feeds()
    feed_info = _classify_from_real_feeds(ip_address, feeds)
    geo = await _resolve_real_geo(ip_address)
    source = feed_info["source"]

    # Upgrade reputation based on actual observed local attack events in DB
    observed_failures = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.source_ip == ip_address, SecurityEvent.event_type == "failed_login")
        .count()
    )
    if observed_failures >= 5 and not feed_info["is_malicious"]:
        feed_info["reputation_score"] = max(feed_info["reputation_score"], min(92, 55 + observed_failures * 3))
        feed_info["is_malicious"] = True
        feed_info["threat_category"] = "Observed SSH Brute-Force Source"
        feed_info["tags"] = list(set(feed_info["tags"] + ["observed-bruteforce"]))
        feed_info["abuse_reports"] = max(feed_info["abuse_reports"], observed_failures)

    allow_external = (
        enrich_external
        and settings.ENABLE_EXTERNAL_ENRICHMENT
        and is_public_routable_ip(ip_address)
    )

    if allow_external and settings.ABUSEIPDB_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                res = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip_address, "maxAgeInDays": "90"},
                    headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                )
            if res.status_code == 200:
                data = res.json().get("data", {})
                score = int(data.get("abuseConfidenceScore", feed_info["reputation_score"]))
                feed_info["reputation_score"] = score
                feed_info["is_malicious"] = score >= 50
                feed_info["abuse_reports"] = int(data.get("totalReports", feed_info["abuse_reports"]))
                if data.get("isp"):
                    geo["isp"] = data["isp"]
                if data.get("countryCode"):
                    geo["country_code"] = data["countryCode"]
                source = f"{source} + AbuseIPDB"
        except Exception:
            pass

    if allow_external and settings.OTX_API_KEY:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                res = await client.get(
                    f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip_address}/general",
                    headers={"X-OTX-API-KEY": settings.OTX_API_KEY},
                )
            if res.status_code == 200:
                pulses = int(res.json().get("pulse_info", {}).get("count", 0))
                if pulses > 0:
                    feed_info["reputation_score"] = max(feed_info["reputation_score"], min(99, 55 + pulses * 5))
                    feed_info["is_malicious"] = True
                    feed_info["tags"] = list(set(feed_info["tags"] + [f"otx-pulses:{pulses}"]))
                    source = f"{source} + OTX"
        except Exception:
            pass

    now = datetime.now(timezone.utc)
    if existing:
        existing.reputation_score = max(existing.reputation_score, feed_info["reputation_score"])
        existing.threat_category = feed_info["threat_category"] if feed_info["is_malicious"] else existing.threat_category
        existing.is_malicious = existing.is_malicious or feed_info["is_malicious"]
        existing.isp = geo["isp"]
        existing.asn = geo["asn"]
        existing.country = geo["country"]
        existing.country_code = geo["country_code"]
        existing.city = geo["city"]
        existing.latitude = geo["latitude"]
        existing.longitude = geo["longitude"]
        existing.abuse_reports = max(existing.abuse_reports, feed_info["abuse_reports"])
        existing.source = source
        existing.tags = list(set((existing.tags or []) + feed_info["tags"]))
        existing.last_seen = now
        existing.updated_at = now
        db.commit()
        db.refresh(existing)
        return existing

    intel = IPIntelligence(
        ip_address=ip_address,
        reputation_score=feed_info["reputation_score"],
        threat_category=feed_info["threat_category"],
        is_malicious=feed_info["is_malicious"],
        isp=geo["isp"],
        asn=geo["asn"],
        country=geo["country"],
        country_code=geo["country_code"],
        city=geo["city"],
        latitude=geo["latitude"],
        longitude=geo["longitude"],
        abuse_reports=feed_info["abuse_reports"],
        source=source,
        tags=feed_info["tags"],
        last_seen=now,
        updated_at=now,
    )
    db.add(intel)
    db.commit()
    db.refresh(intel)
    return intel


def _score_to_severity(score: int) -> str:
    if score >= 85:
        return "critical"
    if score >= 68:
        return "high"
    if score >= 42:
        return "medium"
    return "low"


async def analyze_and_ingest_event(
    db: Session,
    source_ip: str,
    event_type: str,
    username: str = "unknown",
    endpoint: str = "/api/auth/login",
    description: str = "",
    destination_ip: str = "10.0.1.10",
    source_system: str = "openssh-linux",
    raw_payload: Optional[dict[str, Any]] = None,
    event_timestamp: Optional[datetime] = None,
) -> dict[str, Any]:
    intel = await enrich_ip_intelligence(db, source_ip, enrich_external=False)
    now = event_timestamp or datetime.now(timezone.utc)

    enabled_rules = {
        r.rule_type: r
        for r in db.query(DetectionRule).filter(DetectionRule.is_enabled.is_(True)).all()
    }

    bf_window = enabled_rules["brute_force"].window_minutes if "brute_force" in enabled_rules else 15
    bf_thresh = enabled_rules["brute_force"].threshold if "brute_force" in enabled_rules else 4
    spray_thresh = enabled_rules["password_spray"].threshold if "password_spray" in enabled_rules else 3

    window_start = now - timedelta(minutes=bf_window)
    recent_events = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.source_ip == source_ip,
            SecurityEvent.timestamp >= window_start,
        )
        .all()
    )
    recent_from_ip = len(recent_events)
    recent_failed = sum(1 for e in recent_events if e.event_type == "failed_login")
    distinct_failed_users = len({e.username for e in recent_events if e.event_type == "failed_login"})

    base_score = BASE_EVENT_SCORES.get(event_type, 40)
    rep_boost = int(intel.reputation_score * 0.42)
    velocity_boost = min(30, recent_from_ip * 4 + recent_failed * 6)
    privileged_boost = 10 if username.lower() in ("root", "admin", "administrator", "sysadmin") else 0

    rules_fired: list[str] = []

    if "brute_force" in enabled_rules and event_type == "failed_login" and (recent_failed + 1) >= bf_thresh:
        rules_fired.append(f"{enabled_rules['brute_force'].name} ({recent_failed + 1} failures / {bf_window}m)")
        velocity_boost = max(velocity_boost, 26)

    if "password_spray" in enabled_rules and event_type == "failed_login" and distinct_failed_users >= spray_thresh:
        rules_fired.append(f"{enabled_rules['password_spray'].name} ({distinct_failed_users} accounts)")
        velocity_boost = max(velocity_boost, 24)

    if "port_scan" in enabled_rules and event_type == "port_scan":
        rules_fired.append(enabled_rules["port_scan"].name)

    if "http_pattern" in enabled_rules and (event_type == "api_abuse" or SUSPICIOUS_HTTP_RE.search(endpoint)):
        rules_fired.append(enabled_rules["http_pattern"].name)

    if "privilege_escalation" in enabled_rules and (
        event_type == "privilege_escalation" or (privileged_boost > 0 and event_type != "successful_login")
    ):
        rules_fired.append(enabled_rules["privilege_escalation"].name)

    if "malware_callback" in enabled_rules and event_type == "malware_callback":
        rules_fired.append(enabled_rules["malware_callback"].name)

    if "unusual_login" in enabled_rules and event_type == "anomalous_access":
        rules_fired.append(enabled_rules["unusual_login"].name)

    if intel.is_malicious:
        rules_fired.append(f"Threat Intel Match ({intel.threat_category})")

    if not rules_fired:
        rules_fired.append("Telemetry Baseline Monitor")

    risk_score = min(100, max(5, int(base_score * 0.65 + rep_boost + velocity_boost + privileged_boost)))
    if event_type in ("malware_callback", "privilege_escalation"):
        risk_score = max(risk_score, base_score)
    severity = _score_to_severity(risk_score)
    rule_triggered = " | ".join(rules_fired)
    status = "blocked" if risk_score >= 88 else ("investigating" if risk_score >= 68 else "detected")
    auto_desc = description or (
        f"{event_type.replace('_', ' ').title()} targeting {endpoint} for user '{username}' "
        f"from {source_ip} ({intel.city}, {intel.country})."
    )

    event = SecurityEvent(
        timestamp=now,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_system=source_system,
        country=intel.country,
        country_code=intel.country_code,
        city=intel.city,
        latitude=intel.latitude,
        longitude=intel.longitude,
        event_type=event_type,
        username=username,
        endpoint=endpoint,
        severity=severity,
        risk_score=risk_score,
        status=status,
        rule_triggered=rule_triggered,
        description=auto_desc,
        raw_payload=raw_payload or {"sensor": source_system, "velocity_window": recent_from_ip + 1},
    )
    db.add(event)
    db.commit()
    db.refresh(event)

    # Mark IP malicious in DB if high brute-force velocity observed
    if recent_failed + 1 >= bf_thresh and not intel.is_malicious:
        intel.is_malicious = True
        intel.reputation_score = max(intel.reputation_score, 78)
        intel.threat_category = "Observed Brute-Force Attacker"
        intel.abuse_reports = max(intel.abuse_reports, recent_failed + 1)
        db.commit()

    created_alert: Optional[Alert] = None
    created_incident: Optional[Incident] = None

    if risk_score >= 68:
        created_alert = Alert(
            title=f"{severity.upper()}: {event_type.replace('_', ' ').title()} from {source_ip}",
            description=f"{auto_desc} Triggered: {rule_triggered}",
            severity=severity,
            status="open",
            source_ip=source_ip,
            event_id=event.id,
            risk_score=risk_score,
            rule_name=rules_fired[0],
            created_at=now,
        )
        db.add(created_alert)
        db.commit()
        db.refresh(created_alert)

    if risk_score >= 86:
        open_inc = (
            db.query(Incident)
            .filter(
                Incident.source_ip == source_ip,
                Incident.status.in_(["open", "investigating"]),
            )
            .first()
        )
        if open_inc:
            db.add(IncidentEvent(incident_id=open_inc.id, event_id=event.id))
            db.commit()
        else:
            inc_num = db.query(Incident).count() + 101
            created_incident = Incident(
                incident_code=f"INC-{inc_num}",
                title=f"Automated Escalation: {rules_fired[0]} ({source_ip})",
                description=(
                    f"ThreatScope Detection Engine escalated critical activity from {source_ip} "
                    f"({intel.country}). {auto_desc}"
                ),
                severity=severity,
                status="open",
                assignee_name="Alex Rivera",
                source_ip=source_ip,
                affected_assets=[endpoint, f"user:{username}", source_system],
                timeline=[
                    {
                        "ts": now.isoformat(),
                        "actor": "ThreatScope Detection Engine",
                        "message": f"Incident auto-created (Risk Score {risk_score}/100). Rule: {rule_triggered}",
                    }
                ],
                created_at=now,
                updated_at=now,
            )
            db.add(created_incident)
            db.commit()
            db.refresh(created_incident)
            db.add(IncidentEvent(incident_id=created_incident.id, event_id=event.id))
            db.commit()

    return {
        "event": event,
        "alert": created_alert,
        "incident": created_incident,
        "intel": intel,
    }
