from fastapi.testclient import TestClient
from app.main import app


def test_health_and_authenticated_overview():
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "healthy"
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"

        # Telemetry overview must require authentication
        unauth_ov = client.get("/api/dashboard/overview")
        assert unauth_ov.status_code == 401

        a_login = client.post(
            "/api/auth/login",
            json={"email": "analyst@threatscope.io", "password": "SocAnalyst!2026"},
        )
        assert a_login.status_code == 200
        headers = {"Authorization": f"Bearer {a_login.json()['access_token']}"}

        ov = client.get("/api/dashboard/overview", headers=headers)
        assert ov.status_code == 200
        data = ov.json()
        assert data["kpis"]["total_events"] >= 50
        assert len(data["detection_summary"]) >= 7


def test_rbac_auth_real_dataset_and_ai_analyst():
    with TestClient(app) as client:
        unauth = client.post(
            "/api/events/ingest",
            json={"source_ip": "183.62.140.253", "event_type": "failed_login"},
        )
        assert unauth.status_code == 401

        v_login = client.post(
            "/api/auth/login",
            json={"email": "viewer@threatscope.io", "password": "SecViewer!2026"},
        )
        assert v_login.status_code == 200
        v_headers = {"Authorization": f"Bearer {v_login.json()['access_token']}"}
        assert (
            client.post(
                "/api/events/ingest",
                json={"source_ip": "183.62.140.253", "event_type": "failed_login"},
                headers=v_headers,
            ).status_code
            == 403
        )

        a_login = client.post(
            "/api/auth/login",
            json={"email": "analyst@threatscope.io", "password": "SocAnalyst!2026"},
        )
        assert a_login.status_code == 200
        a_headers = {"Authorization": f"Bearer {a_login.json()['access_token']}"}

        # Real OpenSSH brute-force IP from Loghub dataset
        ing = client.post(
            "/api/events/ingest",
            json={
                "source_ip": "183.62.140.253",
                "event_type": "malware_callback",
                "username": "root",
                "endpoint": "sshd://22",
            },
            headers=a_headers,
        )
        assert ing.status_code == 200
        body = ing.json()
        assert body["event"]["risk_score"] >= 85
        assert body["alert"] is not None

        # Ingest additional real OpenSSH batch from backend/data/openssh_2k.log
        ds_res = client.post(
            "/api/datasets/ingest-real?dataset=openssh&count=8",
            headers=a_headers,
        )
        assert ds_res.status_code == 200
        assert ds_res.json()["processed"] == 8

        # AI Security Analyst investigation + human approval
        alert_id = body["alert"]["id"]
        agent_res = client.post(
            "/api/agent/investigate",
            json={
                "target_type": "alert",
                "target_id": alert_id,
                "analyst_question": "Assess SSH brute-force risk",
            },
            headers=a_headers,
        )
        assert agent_res.status_code == 200
        run = agent_res.json()
        assert run["status"] == "needs_review"
        assert len(run["tool_calls"]) >= 6

        approve_res = client.post(f"/api/agent/runs/{run['id']}/approve", headers=a_headers)
        assert approve_res.status_code == 200
        assert approve_res.json()["agent_run"]["status"] == "approved"

        rep = client.get("/api/reports/export?format=markdown", headers=a_headers)
        assert rep.status_code == 200
        assert "Detection Rule Summary" in rep.text
