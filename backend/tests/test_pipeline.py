import uuid
from fastapi.testclient import TestClient

from app.main import app
from app.services.normalization import parse_and_normalize_logs


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_normalization_preserves_parse_status_and_hostname():
    syslog = "Nov 29 10:15:02 bastion-01 sshd[9102]: Failed password for admin from 198.51.100.44 port 51002 ssh2"
    rows = parse_and_normalize_logs(syslog, fmt="syslog", source_system="openssh-linux", data_origin="imported")
    assert len(rows) == 1
    assert rows[0]["source_ip"] == "198.51.100.44"
    assert rows[0]["hostname"] == "bastion-01"
    assert rows[0]["parse_status"] == "parsed"
    assert rows[0]["data_origin"] == "imported"

    # Malformed JSON record missing IP must NOT silently invent 8.8.8.8
    bad_json = '[{"username": "alice", "endpoint": "/login"}]'
    bad_rows = parse_and_normalize_logs(bad_json, fmt="json", source_system="custom-json")
    assert len(bad_rows) == 1
    assert bad_rows[0]["parse_status"] == "failed"
    assert "Missing source IP" in bad_rows[0]["parse_error"]
    assert bad_rows[0]["source_ip"] != "8.8.8.8"


def test_idempotency_alert_dedup_evidence_and_false_positive_feedback():
    with TestClient(app) as client:
        headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        admin_headers = _login(client, "admin@threatscope.io", "ThreatAdmin!2026")

        # Unique idempotency key & IP per run guarantees clean repeatable verification
        run_tag = uuid.uuid4().hex[:8]
        test_ip = f"203.0.113.{(int(run_tag[:2], 16) % 200) + 10}"
        idem = f"idem-test-{run_tag}-001"
        idem2 = f"idem-test-{run_tag}-002"
        first = client.post(
            "/api/events/ingest",
            json={
                "source_ip": test_ip,
                "event_type": "privilege_escalation",
                "username": "root",
                "hostname": "app-prod-02",
                "endpoint": "sudo://root",
                "data_origin": "live",
                "idempotency_key": idem,
            },
            headers=headers,
        )
        assert first.status_code == 200
        body1 = first.json()
        assert body1["deduplicated"] is False
        ev1 = body1["event"]
        assert ev1["event_uid"]
        assert ev1["hostname"] == "app-prod-02"
        assert ev1["data_origin"] == "live"
        assert ev1["detection_status"] == "detected"
        # Separated response status: never falsely marked verified_blocked automatically
        assert ev1["response_status"] == "pending_review"
        assert ev1["detection_evidence"]["score_breakdown"] is not None
        assert body1["alert"] is not None
        alert_id = body1["alert"]["id"]

        # Replay with identical idempotency key returns same event without duplicating
        replay = client.post(
            "/api/events/ingest",
            json={
                "source_ip": test_ip,
                "event_type": "privilege_escalation",
                "username": "root",
                "idempotency_key": idem,
            },
            headers=headers,
        )
        assert replay.status_code == 200
        assert replay.json()["deduplicated"] is True
        assert replay.json()["event"]["event_uid"] == ev1["event_uid"]

        # Second distinct event for same IP + rule groups into existing open alert (occurrence_count >= 2)
        second = client.post(
            "/api/events/ingest",
            json={
                "source_ip": test_ip,
                "event_type": "privilege_escalation",
                "username": "root",
                "idempotency_key": idem2,
            },
            headers=headers,
        )
        assert second.status_code == 200
        assert second.json()["alert"]["id"] == alert_id
        assert second.json()["alert"]["occurrence_count"] >= 2

        # False-positive feedback updates alert & event detection_status
        fp = client.patch(
            f"/api/alerts/{alert_id}",
            json={"status": "resolved", "false_positive": True},
            headers=headers,
        )
        assert fp.status_code == 200
        assert fp.json()["false_positive"] is True

        # System health & retention endpoints
        health = client.get("/api/system/health", headers=headers)
        assert health.status_code == 200
        hdata = health.json()
        assert hdata["totals"]["events"] >= 50
        assert "origins" in hdata
        assert "parse_status" in hdata
        assert len(hdata["retention_policies"]) >= 3
        assert "x-request-id" in health.headers

        ret = client.get("/api/admin/retention", headers=headers)
        assert ret.status_code == 200

        upd = client.patch(
            "/api/admin/retention/security_events",
            json={"retain_days": 120},
            headers=admin_headers,
        )
        assert upd.status_code == 200
        assert upd.json()["retain_days"] == 120

        apply_res = client.post("/api/admin/retention/apply", headers=admin_headers)
        assert apply_res.status_code == 200
        assert apply_res.json()["status"] == "applied"

        # Phase 4 endpoints: paginated live events, global search, and extended dashboard KPIs
        paginated = client.get("/api/events/paginated?page=1&page_size=10", headers=headers)
        assert paginated.status_code == 200
        pdata = paginated.json()
        assert len(pdata["items"]) <= 10
        assert pdata["total"] >= 50

        search_res = client.get(f"/api/search?q={test_ip}", headers=headers)
        assert search_res.status_code == 200
        assert len(search_res.json()["events"]) >= 1

        ov = client.get("/api/dashboard/overview?hours=24", headers=headers).json()
        assert "monitored_assets" in ov["kpis"]
        assert "active_collectors" in ov["kpis"]
        assert "ai_investigations" in ov["kpis"]

        # Phase 5: Rule metrics + tuning + authorized containment verification
        rules_res = client.get("/api/rules/metrics", headers=headers)
        assert rules_res.status_code == 200
        rules_list = rules_res.json()
        assert len(rules_list) >= 7
        first_rule = rules_list[0]
        prev_ver = first_rule["version"]

        tuned = client.patch(
            f"/api/rules/{first_rule['id']}",
            json={"threshold": first_rule["threshold"]},
            headers=admin_headers,
        )
        assert tuned.status_code == 200
        assert tuned.json()["version"] == prev_ver + 1

        # Create a fresh open alert and verify authorized containment separation
        contain_ip = f"203.0.113.{(int(run_tag[2:4], 16) % 200) + 10}"
        c_ing = client.post(
            "/api/events/ingest",
            json={
                "source_ip": contain_ip,
                "event_type": "malware_callback",
                "username": "svc_app",
                "idempotency_key": f"idem-contain-{run_tag}",
            },
            headers=headers,
        )
        assert c_ing.status_code == 200
        assert c_ing.json()["event"]["response_status"] == "pending_review"
        c_alert_id = c_ing.json()["alert"]["id"]

        contain_res = client.post(
            f"/api/alerts/{c_alert_id}/contain",
            json={"action": "verified_blocked", "notes": "Blocked at perimeter WAF"},
            headers=headers,
        )
        assert contain_res.status_code == 200
        assert contain_res.json()["response_status"] == "verified_blocked"
        assert contain_res.json()["updated_events"] >= 1

