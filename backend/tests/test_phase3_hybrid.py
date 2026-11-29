import uuid

from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import Alert, MLModelVersion, MLPredictionLog


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_hybrid_detection_fallback_and_ml_fusion(monkeypatch, tmp_path):
    monkeypatch.setenv("ML_ARTIFACT_DIR", str(tmp_path))

    # Ensure clean untrained state first
    with SessionLocal() as db:
        db.query(MLPredictionLog).delete()
        db.query(MLModelVersion).delete()
        db.commit()

    with TestClient(app) as client:
        analyst = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        tag = uuid.uuid4().hex[:8]
        ip1 = f"198.51.100.{(int(tag[:2], 16) % 180) + 20}"

        # 1. Rule-only fallback when no ML model is trained
        r1 = client.post(
            "/api/events/ingest",
            json={
                "source_ip": ip1,
                "event_type": "malware_callback",
                "username": "svc-worker",
                "endpoint": "/c2/beacon",
                "data_origin": "synthetic",
                "idempotency_key": f"p3-untrained-{tag}",
            },
            headers=analyst,
        )
        assert r1.status_code == 200, r1.text
        ev1 = r1.json()["event"]
        hybrid1 = ev1["detection_evidence"]["hybrid_assessment"]
        assert hybrid1["mode"] == "rule_only_fallback"
        assert hybrid1["ml_signal"]["status"] == "untrained"
        assert ev1["risk_score"] >= 85
        assert ev1["response_status"] == "pending_review"
        assert r1.json()["alert"] is not None

        # 2. Train ML models and verify hybrid fusion on subsequent ingestion
        train_res = client.post("/api/ml/train", json={"test_ratio": 0.25}, headers=analyst)
        assert train_res.status_code == 200, train_res.text

        ip2 = f"100.64.{(int(tag[2:4], 16) % 250) + 1}.{(int(tag[4:6], 16) % 250) + 1}"
        with SessionLocal() as db:
            db.query(Alert).filter(Alert.source_ip == ip2).delete()
            db.commit()
        r2 = client.post(
            "/api/events/ingest",
            json={
                "source_ip": ip2,
                "event_type": "privilege_escalation",
                "username": "root",
                "endpoint": "sudo://root",
                "data_origin": "synthetic",
                "idempotency_key": f"p3-hybrid-{tag}",
            },
            headers=analyst,
        )
        assert r2.status_code == 200, r2.text
        ev2 = r2.json()["event"]
        hybrid2 = ev2["detection_evidence"]["hybrid_assessment"]
        assert hybrid2["mode"] == "hybrid_rule_plus_ml"
        assert hybrid2["ml_signal"]["status"] == "scored"
        assert hybrid2["ml_signal"]["model_version"]
        assert 0.0 <= hybrid2["ml_signal"]["threat_probability"] <= 1.0
        assert 0.0 <= hybrid2["uncertainty"] <= 1.0
        assert ev2["response_status"] == "pending_review"
        assert hybrid2["ml_signal"]["model_version"] in r2.json()["alert"]["description"]

        # 3. Incompatible feature schema skips ML gracefully without failing ingestion
        with SessionLocal() as db:
            active = db.query(MLModelVersion).filter(MLModelVersion.is_active.is_(True)).first()
            assert active is not None
            active.feature_schema = ["incompatible_column_only"]
            db.commit()

        r3 = client.post(
            "/api/events/ingest",
            json={
                "source_ip": ip2,
                "event_type": "privilege_escalation",
                "username": "root",
                "endpoint": "sudo://root",
                "data_origin": "synthetic",
                "idempotency_key": f"p3-incompat-{tag}",
            },
            headers=analyst,
        )
        assert r3.status_code == 200, r3.text
        hybrid3 = r3.json()["event"]["detection_evidence"]["hybrid_assessment"]
        assert hybrid3["mode"] == "rule_only_fallback"
        assert hybrid3["ml_signal"]["status"] == "skipped_incompatible"

