import csv
import hashlib
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Optional

SUSPICIOUS_HTTP_RE = re.compile(
    r"(union\s+select|or\s+1=1|<script|\.\./\.\./|/etc/passwd|xp_cmdshell|sleep\(\d+\))",
    re.IGNORECASE,
)
SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)",
)
SYSLOG_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)(?: port \d+)?",
    re.IGNORECASE,
)
SYSLOG_INVALID_USER_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
SYSLOG_PAM_FAILURE_RE = re.compile(
    r"authentication failure;[^\n]*?rhost=(?P<ip>\d+\.\d+\.\d+\.\d+)(?:[^\n]*?user=(?P<user>\S+))?",
    re.IGNORECASE,
)
SYSLOG_BREAKIN_RE = re.compile(
    r"POSSIBLE BREAK-IN ATTEMPT!.*?\[(?P<ip>\d+\.\d+\.\d+\.\d+)\]",
    re.IGNORECASE,
)
SYSLOG_PORT_PROBE_RE = re.compile(
    r"(?:Did not receive identification string from|Connection closed by) (?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
SYSLOG_ACCEPTED_RE = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)",
    re.IGNORECASE,
)
NGINX_RE = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+-\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)[^"]*"\s+(?P<status>\d{3})',
)

VALID_EVENT_TYPES = {
    "failed_login",
    "port_scan",
    "api_abuse",
    "malware_callback",
    "privilege_escalation",
    "anomalous_access",
    "successful_login",
}


def _clean_valid_ip(raw: str) -> tuple[str, Optional[str]]:
    candidate = raw.strip()
    if not candidate:
        return "", "Missing source IP"
    try:
        return str(ipaddress.ip_address(candidate)), None
    except ValueError:
        # Handle zero-padded IPv4 octets found in some legacy logs
        parts = candidate.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            try:
                normalized = ".".join(str(int(p)) for p in parts)
                return str(ipaddress.ip_address(normalized)), None
            except ValueError:
                pass
        return "", f"Unparseable IP '{candidate[:32]}'"


def _parse_timestamp(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)
    text = str(raw).strip()
    if not text:
        return None
    for candidate in (text, text.replace("Z", "+00:00")):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _build_record_fingerprint(rec: dict[str, Any], raw_line: str = "") -> str:
    basis = raw_line or json.dumps(rec, sort_keys=True, default=str)
    return hashlib.sha256(basis.encode("utf-8", errors="ignore")).hexdigest()[:32]


def _normalize_record(
    rec: dict[str, Any],
    default_system: str = "imported-logs",
    data_origin: str = "imported",
    raw_line: str = "",
) -> dict[str, Any]:
    event_id = str(rec.get("EventID") or rec.get("event_id") or "")
    raw_ip = str(
        rec.get("source_ip")
        or rec.get("IpAddress")
        or rec.get("client_ip")
        or rec.get("src_ip")
        or rec.get("ip")
        or ""
    )
    source_ip, ip_err = _clean_valid_ip(raw_ip)

    raw_dest = str(rec.get("destination_ip") or rec.get("dst_ip") or "").strip()
    dest_ip, _ = _clean_valid_ip(raw_dest) if raw_dest else ("10.0.1.10", None)

    username = str(
        rec.get("username")
        or rec.get("TargetUserName")
        or rec.get("user")
        or ""
    ).strip() or "unknown"

    hostname = str(
        rec.get("hostname")
        or rec.get("WorkstationName")
        or rec.get("host")
        or ""
    ).strip()

    endpoint = str(
        rec.get("endpoint")
        or rec.get("path")
        or rec.get("TargetServerName")
        or rec.get("WorkstationName")
        or ""
    ).strip() or "/api/auth/login"

    source_system = str(rec.get("source_system") or rec.get("Channel") or default_system).strip()
    raw_event_type = str(rec.get("event_type") or "").strip().lower()

    parse_errors: list[str] = []
    if ip_err:
        parse_errors.append(ip_err)

    if not raw_event_type:
        if event_id == "4625":
            raw_event_type = "failed_login"
        elif event_id == "4624":
            raw_event_type = "successful_login"
        elif event_id in ("4672", "4728", "4732"):
            raw_event_type = "privilege_escalation"
        elif SUSPICIOUS_HTTP_RE.search(endpoint) or SUSPICIOUS_HTTP_RE.search(str(rec.get("query", ""))):
            raw_event_type = "api_abuse"
        elif str(rec.get("status_code") or rec.get("status") or "").startswith(("401", "403")):
            raw_event_type = "failed_login"
        else:
            raw_event_type = "anomalous_access"

    if raw_event_type not in VALID_EVENT_TYPES:
        parse_errors.append(f"Unknown event_type '{raw_event_type}' mapped to anomalous_access")
        raw_event_type = "anomalous_access"

    parse_status = "failed" if not source_ip else ("partial" if parse_errors else "parsed")
    desc = str(rec.get("description") or rec.get("message") or "").strip()
    if not desc and event_id:
        desc = f"Normalized Windows Security EventID {event_id} for account '{username}' from {source_ip or 'unresolved-ip'}."

    parsed_ts = _parse_timestamp(rec.get("timestamp") or rec.get("@timestamp") or rec.get("time"))

    return {
        "source_ip": source_ip or "0.0.0.0",
        "destination_ip": dest_ip or "10.0.1.10",
        "hostname": hostname,
        "source_system": source_system,
        "data_origin": data_origin,
        "parse_status": parse_status,
        "parse_error": "; ".join(parse_errors)[:250],
        "event_type": raw_event_type,
        "username": username,
        "endpoint": endpoint,
        "description": desc,
        "event_timestamp": parsed_ts,
        "fingerprint": _build_record_fingerprint(rec, raw_line=raw_line),
        "raw_payload": rec,
    }


def _extract_syslog_hostname(line: str) -> str:
    m = SYSLOG_PREFIX_RE.match(line)
    return m.group("host") if m else ""


def parse_and_normalize_logs(
    content: str,
    fmt: str = "auto",
    source_system: str = "imported-logs",
    data_origin: str = "imported",
) -> list[dict[str, Any]]:
    """
    Normalizes heterogeneous real log formats (JSON/NDJSON, CSV, OpenSSH/Linux PAM syslog,
    Windows Event logs, Nginx/Apache access logs) into ThreatScope event dicts while
    recording parse status and preserving original timestamps/evidence.
    """
    text = content.strip()
    if not text:
        return []

    detected = fmt
    if detected == "auto":
        first_line = text.splitlines()[0].lower()
        if text.startswith("[") or text.startswith("{"):
            detected = "json"
        elif "," in first_line and (
            "source_ip" in first_line or "ipaddress" in first_line or "eventid" in first_line or "client_ip" in first_line
        ):
            detected = "csv"
        else:
            detected = "syslog"

    normalized: list[dict[str, Any]] = []

    if detected == "json":
        try:
            parsed = json.loads(text)
            rows = parsed if isinstance(parsed, list) else [parsed]
            for r in rows[:300]:
                if isinstance(r, dict):
                    normalized.append(
                        _normalize_record(r, default_system=source_system, data_origin=data_origin)
                    )
            return normalized
        except json.JSONDecodeError:
            for line in text.splitlines()[:300]:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    if isinstance(r, dict):
                        normalized.append(
                            _normalize_record(
                                r,
                                default_system=source_system,
                                data_origin=data_origin,
                                raw_line=line,
                            )
                        )
                except json.JSONDecodeError:
                    continue
            return normalized

    if detected == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader):
            if idx >= 300:
                break
            normalized.append(
                _normalize_record(dict(row), default_system=source_system, data_origin=data_origin)
            )
        return normalized

    for line in text.splitlines()[:500]:
        line = line.strip()
        if not line:
            continue
        hostname = _extract_syslog_hostname(line)

        m_fail = SYSLOG_FAILED_RE.search(line)
        if m_fail:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_fail.group("ip"),
                        "hostname": hostname,
                        "username": m_fail.group("user"),
                        "event_type": "failed_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_pam = SYSLOG_PAM_FAILURE_RE.search(line)
        if m_pam:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_pam.group("ip"),
                        "hostname": hostname,
                        "username": m_pam.group("user") or "root",
                        "event_type": "failed_login",
                        "endpoint": "pam://sshd",
                        "source_system": source_system or "linux-pam",
                        "message": line,
                    },
                    default_system="linux-pam",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_inv = SYSLOG_INVALID_USER_RE.search(line)
        if m_inv:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_inv.group("ip"),
                        "hostname": hostname,
                        "username": m_inv.group("user"),
                        "event_type": "failed_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_brk = SYSLOG_BREAKIN_RE.search(line)
        if m_brk:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_brk.group("ip"),
                        "hostname": hostname,
                        "username": "unknown",
                        "event_type": "anomalous_access",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_probe = SYSLOG_PORT_PROBE_RE.search(line)
        if m_probe:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_probe.group("ip"),
                        "hostname": hostname,
                        "username": "scanner",
                        "event_type": "port_scan",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_ok = SYSLOG_ACCEPTED_RE.search(line)
        if m_ok:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_ok.group("ip"),
                        "hostname": hostname,
                        "username": m_ok.group("user"),
                        "event_type": "successful_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )
            continue

        m_web = NGINX_RE.search(line)
        if m_web:
            path = m_web.group("path")
            status_code = m_web.group("status")
            etype = (
                "api_abuse"
                if SUSPICIOUS_HTTP_RE.search(path)
                else ("failed_login" if status_code in ("401", "403") else "anomalous_access")
            )
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_web.group("ip"),
                        "username": m_web.group("user"),
                        "endpoint": path,
                        "status_code": status_code,
                        "timestamp": m_web.group("ts"),
                        "event_type": etype,
                        "source_system": source_system or "nginx-waf",
                        "message": line,
                    },
                    default_system="nginx-waf",
                    data_origin=data_origin,
                    raw_line=line,
                )
            )

    return normalized

