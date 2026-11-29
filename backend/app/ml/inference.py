from __future__ import annotations

import time
from typing import Any

import numpy as np
from sqlalchemy.orm import Session

from ..models import MLModelVersion, MLPredictionLog, SecurityEvent
from ..schemas import MLPredictRequest
from .explainability import compute_local_attributions
from .features import FEATURE_NAMES, build_feature_row_from_event, extract_event_features
from .registry import get_active_supervised_model, get_latest_anomaly_model, load_model_bundle


def _band_from_probability(prob: float | None, anomaly_flag: bool) -> str:
    if prob is None:
        return "anomalous" if anomaly_flag else "normal"
    if prob >= 0.80:
        return "critical"
    if prob >= 0.55:
        return "high"
    if prob >= 0.30:
        return "medium"
    return "low"


def predict_telemetry(db: Session, request: MLPredictRequest) -> MLPredictionLog:
    """Run live ML inference using the active or selected trained model version plus companion anomaly scoring."""
    primary_model_row: MLModelVersion | None = None
    if request.model_version_id is not None:
        primary_model_row = (
            db.query(MLModelVersion).filter(MLModelVersion.id == request.model_version_id).first()
        )
        if not primary_model_row:
            raise ValueError(f"Requested model_version_id={request.model_version_id} not found.")
    else:
        primary_model_row = get_active_supervised_model(db)
        if primary_model_row is None:
            primary_model_row = get_latest_anomaly_model(db)

    if primary_model_row is None:
        raise RuntimeError("No trained ML model is available yet. Run model training first.")

    if request.event_id is not None:
        event = db.query(SecurityEvent).filter(SecurityEvent.id == request.event_id).first()
        if not event:
            raise ValueError(f"SecurityEvent {request.event_id} not found.")
        feature_map = build_feature_row_from_event(db, event)
    else:
        feature_map = extract_event_features(request.model_dump())

    bundle = load_model_bundle(
        primary_model_row.artifact_path,
        expected_sha256=primary_model_row.artifact_sha256,
    )
    expected_features: list[str] = list(bundle["feature_names"])
    if expected_features != FEATURE_NAMES:
        raise RuntimeError("Model feature schema mismatch between saved artifact and live extractor.")

    vector = np.array([[float(feature_map[name]) for name in expected_features]], dtype=float)
    scaler = bundle.get("scaler")
    model = bundle["model"]
    model_family = bundle["model_family"]
    requires_scaling = bool(bundle.get("requires_scaling", False))
    X_input = scaler.transform(vector) if (requires_scaling and scaler is not None) else vector

    start = time.perf_counter()
    threat_probability: float | None = None
    anomaly_score: float | None = None
    scores_calibrated = bool(primary_model_row.scores_calibrated)
    anomaly_flagged = False

    if primary_model_row.task_type == "supervised_binary":
        proba = model.predict_proba(X_input)[0]
        pos_idx = list(model.classes_).index(1) if 1 in list(model.classes_) else -1
        threat_probability = round(float(proba[pos_idx] if pos_idx >= 0 else 0.0), 4)
        predicted_label = "threat" if threat_probability >= 0.50 else "benign"

        # Companion unsupervised Isolation Forest score if available
        companion = get_latest_anomaly_model(db)
        if companion is not None:
            try:
                comp_bundle = load_model_bundle(
                    companion.artifact_path,
                    expected_sha256=companion.artifact_sha256,
                )
                comp_scaler = comp_bundle.get("scaler")
                comp_input = comp_scaler.transform(vector) if comp_scaler is not None else vector
                raw_score = -comp_bundle["model"].decision_function(comp_input)[0]
                anomaly_score = round(float(raw_score), 4)
                anomaly_flagged = bool(comp_bundle["model"].predict(comp_input)[0] == -1)
            except FileNotFoundError:
                anomaly_score = None
    else:
        raw_pred = int(model.predict(X_input)[0])
        raw_score = -model.decision_function(X_input)[0]
        anomaly_score = round(float(raw_score), 4)
        anomaly_flagged = raw_pred == -1
        predicted_label = "anomaly" if anomaly_flagged else "normal"
        scores_calibrated = False

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

    attributions = compute_local_attributions(
        model_family=model_family,
        model=model,
        scaler=scaler,
        feature_vector=vector,
        feature_names=expected_features,
        baseline_stats=bundle.get("baseline_stats"),
        top_k=6,
    )

    log_entry = MLPredictionLog(
        model_version_id=primary_model_row.id,
        event_id=request.event_id,
        model_name=primary_model_row.model_name,
        predicted_label=predicted_label,
        threat_probability=threat_probability,
        anomaly_score=anomaly_score,
        scores_calibrated=scores_calibrated,
        confidence_band=_band_from_probability(threat_probability, anomaly_flagged),
        inference_latency_ms=elapsed_ms,
        feature_values=feature_map,
        top_attributions=attributions,
    )
    db.add(log_entry)
    db.commit()
    db.refresh(log_entry)
    return log_entry

