import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import httpx
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import IPIntelligence, SecurityEvent

settings = get_settings()
DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
FEEDS_FILE = DATA_DIR / "threat_feeds.json"
GEO_CACHE_FILE = DATA_DIR / "real_geo_cache.json"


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


async def resolve_real_geo(ip_address: str) -> dict[str, Any]:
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


def classify_from_real_feeds(ip_address: str, feeds: dict[str, set[str]]) -> dict[str, Any]:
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
    commit: bool = True,
) -> IPIntelligence:
    existing = db.query(IPIntelligence).filter(IPIntelligence.ip_address == ip_address).first()
    if existing and not enrich_external:
        return existing

    feeds = load_real_threat_feeds()
    feed_info = classify_from_real_feeds(ip_address, feeds)
    geo = await resolve_real_geo(ip_address)
    source = feed_info["source"]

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
        if commit:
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
    if commit:
        db.commit()
        db.refresh(intel)
    else:
        db.flush()
    return intel

