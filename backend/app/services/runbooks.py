from __future__ import annotations

from collections import Counter
from typing import Any

from ..models import IPIntelligence, SecurityEvent

SOC_RUNBOOKS: list[dict[str, Any]] = [
    {
        "id": "RB-AUTH-01",
        "title": "Credential Stuffing & Brute Force Containment",
        "category": "Authentication Abuse",
        "keywords": {"failed_login", "brute_force", "login", "password", "auth", "credential", "spray", "lockout"},
        "mitre_techniques": ["T1110", "T1078"],
        "steps": [
            "Correlate distinct targeted usernames against source IP to distinguish brute force from password spraying.",
            "Verify whether any successful authentication followed prior failed attempts from the same IP or ASN.",
            "If unauthorized success is suspected, revoke active sessions, force credential reset, and require MFA re-enrollment.",
            "Stage temporary WAF/perimeter rate-limit or block rule for the source IP with human analyst approval.",
        ],
        "verification_checks": [
            "Confirm zero new successful logins from the offending IP post-containment.",
            "Audit password reset and MFA token issuance logs for targeted accounts.",
        ],
    },
    {
        "id": "RB-AUTH-02",
        "title": "Privilege Escalation & Sensitive Role Abuse",
        "category": "Identity & Privilege",
        "keywords": {"privilege_escalation", "admin", "sudo", "role", "escalation", "root", "iam", "token"},
        "mitre_techniques": ["T1068", "T1078"],
        "steps": [
            "Identify the parent session, actor identity, and endpoint invoked during the privilege escalation attempt.",
            "Freeze or downgrade elevated role grants and rotate API keys or session signing credentials if compromise is confirmed.",
            "Preserve full audit trail snapshots before terminating suspicious host processes.",
        ],
        "verification_checks": [
            "Verify RBAC directory membership matches approved change tickets.",
            "Confirm no unauthorized admin/service accounts were provisioned.",
        ],
    },
    {
        "id": "RB-WEB-01",
        "title": "Web Application & API Exploitation Triage",
        "category": "Application Security",
        "keywords": {"api_abuse", "anomalous_access", "http", "sql", "xss", "union", "select", "script", "traversal", "waf"},
        "mitre_techniques": ["T1190", "T1059"],
        "steps": [
            "Inspect normalized URI, query parameters, and HTTP response status codes for SQLi, XSS, or path traversal payloads.",
            "Verify downstream database and application logs to establish whether exploitation succeeded (2xx vs 403/400).",
            "Apply targeted WAF signature or endpoint rate-limit policy pending analyst review.",
        ],
        "verification_checks": [
            "Verify 2xx payload responses did not leak database records or internal files.",
            "Confirm WAF block state against follow-up probe traffic.",
        ],
    },
    {
        "id": "RB-NET-01",
        "title": "Network Reconnaissance & Port Scanning",
        "category": "Network Telemetry",
        "keywords": {"port_scan", "scan", "reconnaissance", "nmap", "masscan", "sweep", "probe", "firewall"},
        "mitre_techniques": ["T1046", "T1595"],
        "steps": [
            "Inventory targeted destination ports and hosts touched within the 15-minute correlation window.",
            "Cross-check exposed internal services against external firewall allowlists to confirm no unintended port exposure.",
            "Tag scanning IP on watchlist and escalate if follow-on exploitation or login attempts occur.",
        ],
        "verification_checks": [
            "Confirm exposed services match expected ingress rules.",
            "Verify subsequent traffic from scanner IP is dropped or rate-limited.",
        ],
    },
    {
        "id": "RB-MAL-01",
        "title": "C2 Beaconing & Malware Callback Response",
        "category": "Endpoint & Malware",
        "keywords": {"malware_callback", "malware_beacon", "beacon", "c2", "callback", "payload", "botnet", "tor"},
        "mitre_techniques": ["T1071", "T1105"],
        "steps": [
            "Identify the internal source host/asset initiating outbound callbacks and verify DNS/HTTP destination reputation.",
            "Isolate affected workload/subnet segment pending EDR memory and process tree collection.",
            "Block outbound C2 IP/domain indicators at egress firewall and proxy with analyst authorization.",
        ],
        "verification_checks": [
            "Confirm zero recurrent outbound beacons after host isolation.",
            "Validate EDR scan clearance prior to restoring network access.",
        ],
    },
]

MITRE_DEFINITIONS: dict[str, dict[str, str]] = {
    "T1110": {"tactic": "Credential Access", "name": "Brute Force"},
    "T1078": {"tactic": "Initial Access / Persistence", "name": "Valid Accounts"},
    "T1068": {"tactic": "Privilege Escalation", "name": "Exploitation for Privilege Escalation"},
    "T1190": {"tactic": "Initial Access", "name": "Exploit Public-Facing Application"},
    "T1046": {"tactic": "Discovery", "name": "Network Service Discovery"},
    "T1071": {"tactic": "Command and Control", "name": "Application Layer Protocol"},
    "T1106": {"tactic": "Execution / Abuse", "name": "Native API / Automated API Abuse"},
}


def map_mitre_attack_evidence(
    events: list[SecurityEvent],
    success_after_failure: bool,
    intel: IPIntelligence | None,
) -> list[dict[str, str]]:
    """Map observed telemetry signals to MITRE ATT&CK techniques using concrete evidence only."""
    counts = Counter(e.event_type for e in events)
    mappings: list[dict[str, str]] = []
    seen: set[str] = set()

    def add_mapping(tech_id: str, basis: str) -> None:
        if tech_id in seen:
            return
        meta = MITRE_DEFINITIONS[tech_id]
        seen.add(tech_id)
        mappings.append(
            {
                "technique_id": tech_id,
                "tactic": meta["tactic"],
                "name": meta["name"],
                "evidence_basis": basis,
            }
        )

    if counts.get("failed_login", 0) >= 2 or counts.get("brute_force", 0) >= 1:
        add_mapping(
            "T1110",
            f"Observed {counts.get('failed_login', 0) + counts.get('brute_force', 0)} failed/brute-force authentication events.",
        )
    if success_after_failure:
        add_mapping(
            "T1078",
            "Observed successful authentication after repeated prior failures from the same source IP.",
        )
    if counts.get("privilege_escalation", 0) >= 1:
        add_mapping(
            "T1068",
            f"Recorded {counts.get('privilege_escalation', 0)} privilege_escalation telemetry event(s).",
        )
    if counts.get("anomalous_access", 0) >= 1:
        add_mapping(
            "T1190",
            f"Recorded {counts.get('anomalous_access', 0)} anomalous web/endpoint access event(s).",
        )
    if counts.get("api_abuse", 0) >= 1:
        add_mapping(
            "T1106",
            f"Recorded {counts.get('api_abuse', 0)} high-frequency or malformed API abuse event(s).",
        )
    if counts.get("port_scan", 0) >= 1:
        add_mapping(
            "T1046",
            f"Recorded {counts.get('port_scan', 0)} multi-port reconnaissance/scan event(s).",
        )
    if counts.get("malware_callback", 0) >= 1 or counts.get("malware_beacon", 0) >= 1:
        total_mal = counts.get("malware_callback", 0) + counts.get("malware_beacon", 0)
        add_mapping(
            "T1071",
            f"Recorded {total_mal} malware callback/beaconing event(s)"
            + (f" linked to threat intel ({intel.threat_category})." if intel and intel.is_malicious else "."),
        )

    return mappings


def retrieve_relevant_runbooks(
    event_types: list[str],
    risk_factors: list[str],
    question: str = "",
    top_k: int = 2,
) -> list[dict[str, Any]]:
    """Retrieve the highest-matching verified SOC playbooks grounded in observed vectors and prompt tokens."""
    query_tokens: set[str] = set()
    for et in event_types:
        query_tokens.update(et.lower().replace("-", "_").split("_"))
        query_tokens.add(et.lower())
    for rf in risk_factors:
        query_tokens.update(rf.lower().replace("(", " ").replace(")", " ").split())
    for tok in question.lower().replace("?", " ").replace(",", " ").split():
        if len(tok) >= 3:
            query_tokens.add(tok)

    scored: list[tuple[float, dict[str, Any]]] = []
    for rb in SOC_RUNBOOKS:
        overlap = len(query_tokens & rb["keywords"])
        if overlap > 0:
            score = round(min(1.0, overlap / max(3, len(rb["keywords"]) * 0.45)), 3)
            scored.append(
                (
                    score,
                    {
                        "id": rb["id"],
                        "title": rb["title"],
                        "category": rb["category"],
                        "mitre_techniques": rb["mitre_techniques"],
                        "relevance_score": score,
                        "steps": rb["steps"],
                        "verification_checks": rb["verification_checks"],
                    },
                )
            )

    scored.sort(key=lambda item: item[0], reverse=True)
    if not scored:
        fallback = SOC_RUNBOOKS[0]
        return [
            {
                "id": fallback["id"],
                "title": fallback["title"],
                "category": fallback["category"],
                "mitre_techniques": fallback["mitre_techniques"],
                "relevance_score": 0.25,
                "steps": fallback["steps"],
                "verification_checks": fallback["verification_checks"],
            }
        ]
    return [item[1] for item in scored[:top_k]]

