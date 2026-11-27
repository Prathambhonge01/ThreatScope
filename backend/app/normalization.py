import csv
import io
import json
import re
from typing import Any

SUSPICIOUS_HTTP_RE = re.compile(
    r"(union\s+select|or\s+1=1|<script|\.\./\.\./|/etc/passwd|xp_cmdshell|sleep\(\d+\))",
    re.IGNORECASE,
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
    r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+-\s+(?P<user>\S+)\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<path>[^\s"]+)[^"]*"\s+(?P<status>\d{3})',
)


def _clean_ip(ip: str) -> str:
    parts = ip.strip().split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return ".".join(str(int(p)) for p in parts)
    return ip.strip()


def _normalize_record(rec: dict[str, Any], default_system: str = "imported-logs") -> dict[str, Any]:
    event_id = str(rec.get("EventID") or rec.get("event_id") or "")
    source_ip = _clean_ip(
        str(
            rec.get("source_ip")
            or rec.get("IpAddress")
            or rec.get("client_ip")
            or rec.get("src_ip")
            or rec.get("ip")
            or "8.8.8.8"
        )
    )
    dest_ip = _clean_ip(str(rec.get("destination_ip") or rec.get("dst_ip") or "10.0.1.10"))
    username = str(
        rec.get("username")
        or rec.get("TargetUserName")
        or rec.get("user")
        or "unknown"
    ).strip()
    endpoint = str(
        rec.get("endpoint")
        or rec.get("path")
        or rec.get("TargetServerName")
        or rec.get("WorkstationName")
        or "/api/auth/login"
    ).strip()
    source_system = str(rec.get("source_system") or rec.get("Channel") or default_system).strip()
    raw_event_type = str(rec.get("event_type") or "").strip().lower()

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

    valid_types = {
        "failed_login",
        "port_scan",
        "api_abuse",
        "malware_callback",
        "privilege_escalation",
        "anomalous_access",
        "successful_login",
    }
    if raw_event_type not in valid_types:
        raw_event_type = "anomalous_access"

    desc = str(rec.get("description") or rec.get("message") or "").strip()
    if not desc and event_id:
        desc = f"Normalized Windows Security EventID {event_id} for account '{username}' from {source_ip}."

    return {
        "source_ip": source_ip,
        "destination_ip": dest_ip,
        "source_system": source_system,
        "event_type": raw_event_type,
        "username": username or "unknown",
        "endpoint": endpoint,
        "description": desc,
        "raw_payload": rec,
    }


def parse_and_normalize_logs(
    content: str,
    fmt: str = "auto",
    source_system: str = "imported-logs",
) -> list[dict[str, Any]]:
    """
    Normalizes heterogeneous real log formats (JSON/NDJSON, CSV, OpenSSH/Linux PAM syslog,
    Windows Event logs, Nginx/Apache access logs) into ThreatScope events.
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
                    normalized.append(_normalize_record(r, default_system=source_system))
            return normalized
        except json.JSONDecodeError:
            for line in text.splitlines()[:300]:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    if isinstance(r, dict):
                        normalized.append(_normalize_record(r, default_system=source_system))
                except json.JSONDecodeError:
                    continue
            return normalized

    if detected == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader):
            if idx >= 300:
                break
            normalized.append(_normalize_record(dict(row), default_system=source_system))
        return normalized

    # Real Syslog / OpenSSH / Linux PAM / Nginx parsing
    for line in text.splitlines()[:500]:
        line = line.strip()
        if not line:
            continue

        m_fail = SYSLOG_FAILED_RE.search(line)
        if m_fail:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_fail.group("ip"),
                        "username": m_fail.group("user"),
                        "event_type": "failed_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                )
            )
            continue

        m_pam = SYSLOG_PAM_FAILURE_RE.search(line)
        if m_pam:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_pam.group("ip"),
                        "username": m_pam.group("user") or "root",
                        "event_type": "failed_login",
                        "endpoint": "pam://sshd",
                        "source_system": source_system or "linux-pam",
                        "message": line,
                    },
                    default_system="linux-pam",
                )
            )
            continue

        m_inv = SYSLOG_INVALID_USER_RE.search(line)
        if m_inv:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_inv.group("ip"),
                        "username": m_inv.group("user"),
                        "event_type": "failed_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                )
            )
            continue

        m_brk = SYSLOG_BREAKIN_RE.search(line)
        if m_brk:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_brk.group("ip"),
                        "username": "unknown",
                        "event_type": "anomalous_access",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                )
            )
            continue

        m_probe = SYSLOG_PORT_PROBE_RE.search(line)
        if m_probe:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_probe.group("ip"),
                        "username": "scanner",
                        "event_type": "port_scan",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
                )
            )
            continue

        m_ok = SYSLOG_ACCEPTED_RE.search(line)
        if m_ok:
            normalized.append(
                _normalize_record(
                    {
                        "source_ip": m_ok.group("ip"),
                        "username": m_ok.group("user"),
                        "event_type": "successful_login",
                        "endpoint": "sshd://22",
                        "source_system": source_system or "openssh-linux",
                        "message": line,
                    },
                    default_system="openssh-linux",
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
                        "event_type": etype,
                        "source_system": source_system or "nginx-waf",
                        "message": line,
                    },
                    default_system="nginx-waf",
                )
            )

    return normalized
