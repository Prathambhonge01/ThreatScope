from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from fastapi.testclient import TestClient

from app.main import app
from app.ml.features import FEATURE_NAMES, extract_event_features
from app.ml.preprocessing import chronological_three_way_split


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_chronological_three_way_split_boundaries():
    base = datetime(2026, 6, 1, 0, 0, tzinfo=timezone.utc)
    rows = []
    labels = []
    timestamps = []
    for i in range(30):
        is_threat = 1 if i % 3 == 0 else 0
        rows.append(
            extract_event_features(
                {
                    "timestamp": base + timedelta(minutes=i * 5),
                    "source_ip": "185.220.101.4" if is_threat else "10.0.1.20",
                    "event_type": "brute_force" if is_threat else "successful_login",
                    "status": "blocked" if is_threat else "detected",
                    "failed_attempts_window": 5 if is_threat else 0,
                    "event_count_window": 5 if is_threat else 1,
                }
            )
        )
        labels.append(is_threat)
        timestamps.append(base + timedelta(minutes=i * 5))

    split = chronological_three_way_split(
        pd.DataFrame(rows, columns=FEATURE_NAMES),
        pd.Series(labels),
        pd.Series(timestamps),
        val_ratio=0.20,
        test_ratio=0.20,
    )
    assert split["three_way_feasible"] is True
    assert split["chronological_no_future_leakage"] is True
    assert split["train_max_timestamp"] <= split["val_min_timestamp"]
    assert split["val_max_timestamp"] <= split["test_min_timestamp"]
    assert split["train_count"] >= 4 and split["val_count"] >= 2 and split["test_count"] >= 2


def test_phase2_dataset_quality_sha256_integrity_and_async_jobs(monkeypatch, tmp_path):
    monkeypatch.setenv("ML_ARTIFACT_DIR", str(tmp_path))

    with TestClient(app) as client:
        analyst_headers = _login(client, "analyst@threatscope.io", "SocAnalyst!2026")
        admin_headers = _login(client, "admin@threatscope.io", "ThreatAdmin!2026")

        # 1. Dataset registration & quality report
        ds_res = client.post("/api/ml/datasets/check", headers=analyst_headers)
        assert ds_res.status_code == 200, ds_res.text
        ds = ds_res.json()
        assert ds["schema_version"] == "3.0.0"
        assert ds["readiness_status"] == "ready"
        assert ds["row_count"] >= 12
        assert ds["verified_label_count"] + ds["weak_label_count"] >= ds["row_count"]

        ds_list = client.get("/api/ml/datasets", headers=analyst_headers)
        assert ds_list.status_code == 200
        assert any(d["version_tag"] == ds["version_tag"] for d in ds_list.json())

        # 2. Async training job completes cleanly
        async_res = client.post("/api/ml/train-async", json={"test_ratio": 0.25}, headers=analyst_headers)
        assert async_res.status_code == 202, async_res.text
        job_uid = async_res.json()["job_uid"]

        job_check = client.get(f"/api/ml/jobs/{job_uid}", headers=analyst_headers)
        assert job_check.status_code == 200
        job_body = job_check.json()
        assert job_body["status"] == "completed"
        assert job_body["progress_pct"] == 100
        assert len(job_body["trained_model_ids"]) == 3

        # 3. Active model contains 3-way split, validation selection basis, FNR, and SHA-256 digest
        status_res = client.get("/api/ml/status", headers=analyst_headers).json()
        active = status_res["active_model"]
        assert active is not None
        assert len(active["artifact_sha256"]) == 64
        assert active["dataset_version"].startswith("ds_")
        assert active["feature_schema_version"] == "3.0.0"
        assert "false_negative_rate" in active["metrics"]
        assert "dataset_size" in active["metrics"]
        assert "evaluation_date" in active["metrics"]
        assert active["training_metadata"]["selection_basis"] == "validation_partition_only"
        assert active["training_metadata"]["split"]["chronological_no_future_leakage"] is True

        # 4. Rollback: admin can re-activate an older supervised model version
        supervised_versions = [m for m in status_res["models"] if m["task_type"] == "supervised_binary"]
        inactive = next(m for m in supervised_versions if not m["is_active"])
        rb = client.post(f"/api/ml/models/{inactive['id']}/activate", headers=admin_headers)
        assert rb.status_code == 200
        assert rb.json()["is_active"] is True

        # 5. Tampered artifact is rejected by SHA-256 integrity verification
        tampered_file = Path(tmp_path) / f"{inactive['version_tag']}.joblib"
        assert tampered_file.exists()
        tampered_file.write_bytes(b"corrupted-untrusted-pickle-bytes")
        pred_fail = client.post(
            "/api/ml/predict",
            json={"source_ip": "185.220.101.4", "model_version_id": inactive["id"]},
            headers=analyst_headers,
        )
        assert pred_fail.status_code == 409
        assert "integrity" in pred_fail.json()["detail"].lower()

