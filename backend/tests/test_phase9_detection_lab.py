from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Alert, Incident, SecurityEvent


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_detection_lab_isolation_rbac_and_zero_production_writes():
    with SessionLocal() as db:
        events_before = db.query(SecurityEvent).count()
        alerts_before = db.query(Alert).count()
        incidents_before = db.query(Incident).count()

    with TestClient(app) as client:
        # Unauthenticated blocked
        assert client.get("/api/lab/fixtures").status_code == 401

        viewer = _login(client, "viewer@threatscope.io", "SecViewer!2026")
        analyst = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")

        # Fixtures catalog available to authenticated users
        fx = client.get("/api/lab/fixtures", headers=viewer)
        assert fx.status_code == 200, fx.text
        assert fx.json()["isolated"] is True
        assert fx.json()["mutates_production_db"] is False
        assert len(fx.json()["packs"]) >= 2

        # Viewer cannot execute lab evaluation mutations/runs
        denied = client.post(
            "/api/lab/evaluate",
            json={"pack_id": "core_defensive_suite"},
            headers=viewer,
        )
        assert denied.status_code == 403

        # Analyst runs synthetic + historical read-only replay evaluation
        res = client.post(
            "/api/lab/evaluate",
            json={
                "pack_id": "core_defensive_suite",
                "include_historical_sample": True,
                "historical_limit": 4,
                "risk_threshold": 68,
            },
            headers=analyst,
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["isolated"] is True
        assert body["mutates_production_db"] is False
        assert body["total_evaluated"] >= 6
        assert body["metrics"]["precision"] >= 0.0
        assert body["metrics"]["recall"] >= 0.0

    with SessionLocal() as db:
        assert db.query(SecurityEvent).count() == events_before
        assert db.query(Alert).count() == alerts_before
        assert db.query(Incident).count() == incidents_before

