from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.database import Base, SessionLocal, engine
from app.main import app
from app.ml.features import EXCLUDED_LEAKAGE_COLUMNS, FEATURE_NAMES, extract_event_features
from app.ml.preprocessing import time_and_group_aware_split
from app.ml.validation import DatasetValidationError, validate_training_dataframe
from app.models import MLModelVersion, MLPredictionLog, SecurityEvent


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_ml_feature_schema_has_no_target_leakage():
    for forbidden in ("risk_score", "severity", "detection_status", "response_status", "rule_triggered"):
        assert forbidden not in FEATURE_NAMES
        assert forbidden in EXCLUDED_LEAKAGE_COLUMNS

    feats = extract_event_features(
        {
            "timestamp": datetime(2026, 5, 1, 14, 30, tzinfo=timezone.utc),
            "source_ip": "185.220.101.4",
            "event_type": "http_anomaly",
            "action": "blocked",
            "status_code": 403,
            "bytes_transferred": 2048,
            "endpoint": "/login?id=1 UNION SELECT password",
            "user_agent": "sqlmap/1.7",
            "target_port": 443,
            "is_malicious_feed": 1,
            "ip_reputation_score": 88.0,
            "failed_attempts_window": 4,
            "event_count_window": 6,
            "unique_endpoints_window": 3,
        }
    )
    assert list(feats.keys()) == FEATURE_NAMES
    assert feats["has_suspicious_uri_pattern"] == 1.0
    assert feats["is_automation_user_agent"] == 1.0
    assert feats["is_public_source_ip"] == 1.0


def test_chronological_split_has_no_future_leakage():
    base = datetime(2026, 5, 1, 0, 0, tzinfo=timezone.utc)
    rows = []
    labels = []
    timestamps = []
    for i in range(24):
        is_threat = 1 if i % 3 == 0 else 0
        rows.append(
            extract_event_features(
                {
                    "timestamp": base + timedelta(minutes=i * 10),
                    "source_ip": "185.220.101.4" if is_threat else "10.0.1.20",
                    "event_type": "brute_force" if is_threat else "auth_success",
                    "action": "blocked" if is_threat else "allowed",
                    "status_code": 401 if is_threat else 200,
                    "bytes_transferred": 1024 + i * 10,
                    "failed_attempts_window": 6 if is_threat else 0,
                    "event_count_window": 6 if is_threat else 1,
                }
            )
        )
        labels.append(is_threat)
        timestamps.append(base + timedelta(minutes=i * 10))

    X_df = pd.DataFrame(rows, columns=FEATURE_NAMES)
    y_ser = pd.Series(labels)
    ts_ser = pd.Series(timestamps)

    split = time_and_group_aware_split(X_df, y_ser, ts_ser, test_ratio=0.25)
    assert split["chronological_no_future_leakage"] is True
    assert split["train_max_timestamp"] <= split["test_min_timestamp"]
    assert split["train_positive"] >= 1
    assert split["test_positive"] >= 1


def test_dataset_validation_rejects_bad_inputs():
    valid_row = extract_event_features({"source_ip": "10.0.0.5", "event_type": "auth_success", "status_code": 200})
    X_small = pd.DataFrame([valid_row] * 5, columns=FEATURE_NAMES)
    y_small = pd.Series([0, 1, 0, 1, 0])
    with pytest.raises(DatasetValidationError, match="Insufficient training telemetry"):
        validate_training_dataframe(X_small, y_small, min_samples=12)

    X_single_class = pd.DataFrame([valid_row] * 14, columns=FEATURE_NAMES)
    y_single_class = pd.Series([0] * 14)
    with pytest.raises(DatasetValidationError, match="Insufficient class diversity"):
        validate_training_dataframe(X_single_class, y_single_class, min_samples=12)


def test_ml_api_rbac_untrained_train_predict_and_feedback(monkeypatch, tmp_path):
    monkeypatch.setenv("ML_ARTIFACT_DIR", str(tmp_path))
    Base.metadata.create_all(bind=engine)

    # Clear previous ML tables deterministically inside test workspace
    with SessionLocal() as db:
        db.query(MLPredictionLog).delete()
        db.query(MLModelVersion).delete()
        db.commit()

    with TestClient(app) as client:
        # Unauthenticated rejected
        assert client.get("/api/ml/status").status_code == 401
        assert client.post("/api/ml/train", json={}).status_code == 401

        viewer_headers = _login(client, "viewer@threatscope.io", "SecViewer!2026")
        analyst_headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")

        # Explicit untrained state
        untrained_status = client.get("/api/ml/status", headers=viewer_headers)
        assert untrained_status.status_code == 200
        assert untrained_status.json()["status"] == "untrained"
        assert untrained_status.json()["active_model"] is None

        untrained_predict = client.post("/api/ml/predict", json={"source_ip": "185.220.101.4"}, headers=viewer_headers)
        assert untrained_predict.status_code == 409

        # Viewer forbidden from training
        assert client.post("/api/ml/train", json={}, headers=viewer_headers).status_code == 403

        # Analyst trains real sklearn pipeline on seeded database telemetry
        train_res = client.post("/api/ml/train", json={"test_ratio": 0.25}, headers=analyst_headers)
        assert train_res.status_code == 200, train_res.text
        train_body = train_res.json()
        assert train_body["status"] == "trained"
        assert len(train_body["trained_models"]) == 3

        families = {m["model_family"]: m for m in train_body["trained_models"]}
        assert {"logistic_regression", "random_forest", "isolation_forest"} == set(families.keys())

        lr_model = families["logistic_regression"]
        rf_model = families["random_forest"]
        iso_model = families["isolation_forest"]

        assert lr_model["scores_calibrated"] is True
        assert rf_model["scores_calibrated"] is True
        assert iso_model["scores_calibrated"] is False
        assert iso_model["task_type"] == "unsupervised_anomaly"
        assert iso_model["metrics"]["scores_calibrated"] is False
        assert "confusion_matrix" in rf_model["metrics"]
        assert "pr_auc" in rf_model["metrics"]
        assert rf_model["training_metadata"]["split"]["chronological_no_future_leakage"] is True

        # Analyst cannot activate models (admin privilege separation)
        assert client.post(f"/api/ml/models/{lr_model['id']}/activate", headers=analyst_headers).status_code == 403

        admin_headers = _login(client, "admin@threatscope.io", "ThreatAdmin!2026")

        # Cannot promote unsupervised Isolation Forest as active supervised classifier
        iso_act = client.post(f"/api/ml/models/{iso_model['id']}/activate", headers=admin_headers)
        assert iso_act.status_code == 400

        # Admin can switch active supervised classifier
        lr_act = client.post(f"/api/ml/models/{lr_model['id']}/activate", headers=admin_headers)
        assert lr_act.status_code == 200
        assert lr_act.json()["is_active"] is True

        # Live inference from synthetic payload
        pred_res = client.post(
            "/api/ml/predict",
            json={
                "source_ip": "185.220.101.4",
                "event_type": "brute_force",
                "action": "blocked",
                "status_code": 401,
                "bytes_transferred": 4096,
                "failed_attempts_window": 9,
                "event_count_window": 11,
                "unique_endpoints_window": 3,
                "endpoint": "/login",
                "user_agent": "hydra/9.4",
                "target_port": 22,
                "ip_reputation_score": 92.0,
                "is_malicious_feed": 1,
            },
            headers=viewer_headers,
        )
        assert pred_res.status_code == 200, pred_res.text
        pred = pred_res.json()
        assert pred["predicted_label"] in ("threat", "benign")
        assert 0.0 <= pred["threat_probability"] <= 1.0
        assert pred["anomaly_score"] is not None
        assert pred["scores_calibrated"] is True
        assert len(pred["top_attributions"]) > 0

        # Predict on an existing event in DB
        with SessionLocal() as db:
            ev = db.query(SecurityEvent).first()
            assert ev is not None
            ev_id = ev.id
        ev_pred = client.post(f"/api/ml/predict/event/{ev_id}", headers=analyst_headers)
        assert ev_pred.status_code == 200
        assert ev_pred.json()["event_id"] == ev_id

        # Viewer forbidden from feedback; analyst allowed
        assert (
            client.post(
                f"/api/ml/predictions/{pred['id']}/feedback",
                json={"feedback": "true_positive"},
                headers=viewer_headers,
            ).status_code
            == 403
        )
        fb_res = client.post(
            f"/api/ml/predictions/{pred['id']}/feedback",
            json={"feedback": "true_positive"},
            headers=analyst_headers,
        )
        assert fb_res.status_code == 200
        assert fb_res.json()["analyst_feedback"] == "true_positive"

        # Status now reflects ready, monitoring feedback, and feature drift
        ready_status = client.get("/api/ml/status", headers=viewer_headers)
        assert ready_status.status_code == 200
        body = ready_status.json()
        assert body["status"] == "ready"
        assert body["monitoring"]["feedback_summary"]["reviewed_total"] >= 1
        assert body["monitoring"]["feedback_summary"]["true_positive"] >= 1
        assert len(body["monitoring"]["drift_features"]) > 0
