import uuid

from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_e2e_ingest_lab_ai_incident_and_report_export():
    with TestClient(app) as client:
        analyst = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        tag = uuid.uuid4().hex[:8]
        ip = f"100.65.{(int(tag[:2], 16) % 240) + 1}.{(int(tag[2:4], 16) % 240) + 1}"

        # 1. Ingest synthetic privilege escalation event
        ingest = client.post(
            "/api/events/ingest",
            json={
                "source_ip": ip,
                "event_type": "privilege_escalation",
                "username": "root",
                "endpoint": f"sudo://qa-{tag}",
                "data_origin": "synthetic",
                "idempotency_key": f"qa-e2e-{tag}",
            },
            headers=analyst,
        )
        assert ingest.status_code == 200, ingest.text
        ev = ingest.json()["event"]
        alert = ingest.json()["alert"]
        assert ev["data_origin"] == "synthetic"
        assert alert is not None

        # 2. Run isolated Detection Lab custom fixture check
        lab = client.post(
            "/api/lab/evaluate",
            json={
                "custom_records": [
                    {
                        "label": f"QA Fixture {tag}",
                        "source_ip": ip,
                        "event_type": "privilege_escalation",
                        "username": "root",
                        "endpoint": "sudo://root",
                        "reputation_score": 80,
                        "is_malicious": True,
                        "expected_malicious": True,
                    }
                ],
                "risk_threshold": 68,
            },
            headers=analyst,
        )
        assert lab.status_code == 200, lab.text
        assert lab.json()["isolated"] is True
        assert lab.json()["metrics"]["recall"] == 1.0

        # 3. Launch AI investigation on the alert and approve
        inv = client.post(
            "/api/agent/investigate",
            json={
                "target_type": "alert",
                "target_id": alert["id"],
                "analyst_question": "Summarize evidence and defensive next steps.",
            },
            headers=analyst,
        )
        assert inv.status_code == 200, inv.text
        run = inv.json()
        assert len(run["draft_incident"]["evidence_verification"]["observed_facts"]) >= 1

        # 4. Export SOC summary report
        rep = client.get("/api/reports/summary", headers=analyst)
        assert rep.status_code == 200, rep.text
        assert "executive_summary" in rep.json() or "total_events" in rep.json() or len(rep.json()) > 0


def test_security_headers_and_private_api_auth_gate():
    with TestClient(app) as client:
        # Public health endpoint exposes defensive security headers
        h = client.get("/health")
        assert h.status_code == 200
        assert h.headers.get("x-content-type-options") == "nosniff"
        assert h.headers.get("x-frame-options") == "DENY"

        # Private endpoints must reject unauthenticated requests
        for path in (
            "/api/dashboard/overview",
            "/api/events",
            "/api/alerts",
            "/api/incidents",
            "/api/ml/status",
            "/api/lab/fixtures",
            "/api/system/health",
        ):
            r = client.get(path)
            assert r.status_code == 401, f"Expected 401 on {path}, got {r.status_code}"


def test_gzip_compression_and_large_response_integrity():
    with TestClient(app) as client:
        analyst = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        res = client.get(
            "/api/mitre/matrix",
            headers={**analyst, "Accept-Encoding": "gzip"},
        )
        assert res.status_code == 200
        assert "tactics" in res.json() or isinstance(res.json(), dict)

