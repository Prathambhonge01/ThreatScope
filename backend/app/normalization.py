"""Compatibility facade re-exporting modular normalization service."""

from .services.normalization import (
    NGINX_RE,
    SUSPICIOUS_HTTP_RE,
    SYSLOG_ACCEPTED_RE,
    SYSLOG_BREAKIN_RE,
    SYSLOG_FAILED_RE,
    SYSLOG_INVALID_USER_RE,
    SYSLOG_PAM_FAILURE_RE,
    SYSLOG_PORT_PROBE_RE,
    parse_and_normalize_logs,
)

__all__ = [
    "NGINX_RE",
    "SUSPICIOUS_HTTP_RE",
    "SYSLOG_ACCEPTED_RE",
    "SYSLOG_BREAKIN_RE",
    "SYSLOG_FAILED_RE",
    "SYSLOG_INVALID_USER_RE",
    "SYSLOG_PAM_FAILURE_RE",
    "SYSLOG_PORT_PROBE_RE",
    "parse_and_normalize_logs",
]
