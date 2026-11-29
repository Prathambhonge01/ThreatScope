"""End-to-end workflow: ingest -> detection -> alert -> ML scoring -> AI investigation -> human approval -> incident -> audit."""
import uuid

from fastapi.testclient import TestClient

from app.main import app


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_full_soc_workflow_from_ingest_to_incident(monkeypatch, tmp_path):
    monkeypatch.setenv("ML_ARTIFACT_DIR", str(tmp_path))
    run_tag = uuid.uuid4().hex[:8]
    test_ip = f"198.51.100.{(int(run_tag[:2], 16) % 200) + 10}"

    with TestClient(app) as client:
        analyst = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        viewer = _login(client, "viewer@threatscope.io", "SecViewer!2026")

        # 1. Ingest: detection engine must create an event and an alert.
        ingest = client.post(
            "/api/events/ingest",
            json={
                "source_ip": test_ip,
                "event_type": "privilege_escalation",
                "username": "root",
                "hostname": f"e2e-host-{run_tag}",
                "endpoint": "sudo://root",
                "data_origin": "live",
                "idempotency_key": f"e2e-{run_tag}",
            },
            headers=analyst,
        )
        assert ingest.status_code == 200, ingest.text
        body = ingest.json()
        event_id = body["event"]["id"]
        assert body["alert"] is not None
        alert_id = body["alert"]["id"]
        # Detection and response are tracked separately; nothing is auto-blocked.
        assert body["event"]["response_status"] == "pending_review"

        # 2. The event is queryable through the read APIs.
        found = client.get(f"/api/events?source_ip={test_ip}", headers=viewer)
        assert found.status_code == 200
        assert any(e["id"] == event_id for e in found.json())
        assert any(a["id"] == alert_id for a in client.get("/api/alerts?limit=200", headers=viewer).json())

        # 3. ML: train on stored telemetry, then score this exact event.
        train = client.post("/api/ml/train", json={"test_ratio": 0.25}, headers=analyst)
        assert train.status_code == 200, train.text
        pred = client.post(f"/api/ml/predict/event/{event_id}", headers=analyst)
        assert pred.status_code == 200, pred.text
        assert pred.json()["event_id"] == event_id
        assert pred.json()["threat_probability"] is not None

        # 4. AI analyst investigates the alert using real evidence, ML score and MITRE mapping.
        inv = client.post(
            "/api/agent/investigate",
            json={"target_type": "alert", "target_id": alert_id},
            headers=analyst,
        )
        assert inv.status_code == 200, inv.text
        run = inv.json()
        assert run["status"] == "needs_review"  # never auto-approved
        draft = run["draft_incident"]
        assert draft["ml_assessment"]["status"] == "scored"
        assert any(m["technique_id"] == "T1068" for m in draft["mitre_mappings"])
        tool_names = [t["tool"] for t in run["tool_calls"]]
        for required in ("get_alert", "search_events", "check_ml_threat_score", "map_mitre_techniques", "assess_risk"):
            assert required in tool_names

        # 5. Human review gate: viewers cannot approve, analysts can.
        assert client.post(f"/api/agent/runs/{run['id']}/approve", headers=viewer).status_code == 403
        approved = client.post(f"/api/agent/runs/{run['id']}/approve", headers=analyst)
        assert approved.status_code == 200, approved.text
        incident = approved.json()["incident"]
        assert incident is not None
        assert approved.json()["agent_run"]["status"] == "approved"
        assert any(i["id"] == incident["id"] for i in client.get("/api/incidents", headers=viewer).json())

        # 6. The new asset and technique show up in the workspace views.
        assets = client.get("/api/assets", headers=viewer).json()
        assert any(a["asset_name"] == f"e2e-host-{run_tag}" for a in assets)
        mitre = client.get("/api/mitre/matrix", headers=viewer).json()
        assert any(t["technique_id"] == "T1068" and t["observed_events"] >= 1 for t in mitre["techniques"])

        # 7. Every privileged step left an audit trail.
        audit = client.get("/api/audit-logs", headers=analyst)
        assert audit.status_code == 200
        actions = {row["action"] for row in audit.json()}
        for expected in ("EVENT_INGEST", "ML_MODEL_TRAINING", "AGENT_INVESTIGATE", "AGENT_ACTION_APPROVED"):
            assert expected in actions, f"missing audit action {expected}"

