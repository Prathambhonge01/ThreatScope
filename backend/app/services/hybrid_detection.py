from __future__ import annotations

from typing import Any

import numpy as np
from sqlalchemy.orm import Session

from ..ml.explainability import compute_local_attributions
from ..ml.features import FEATURE_NAMES, extract_event_features
from ..ml.registry import get_active_supervised_model, get_latest_anomaly_model, load_model_bundle
from .detection import score_to_severity


def fuse_detection_signals(
    db: Session,
    *,
    rule_eval: dict[str, Any],
    event_payload: dict[str, Any],
) -> dict[str, Any]:
    """
    Combine deterministic rules, correlation signals, threat intel, and compatible active ML models.
    Each signal remains independently traceable; rule-based detection stays intact if ML is untrained,
    incompatible, or fails artifact integrity checks.
    """
    rule_risk = int(rule_eval["risk_score"])
    rules_fired: list[str] = list(rule_eval.get("rules_fired") or [])
    matched_rules: list[dict[str, Any]] = list((rule_eval.get("evidence") or {}).get("matched_rules") or [])

    ml_signal: dict[str, Any] = {
        "status": "untrained",
        "model_version": None,
        "model_name": None,
        "threat_probability": None,
        "anomaly_score": None,
        "scores_calibrated": False,
        "top_attributions": [],
        "skipped_reason": "No active trained supervised model in registry.",
    }

    active_ml = get_active_supervised_model(db)
    if active_ml is not None:
        if list(active_ml.feature_schema or []) != FEATURE_NAMES:
            ml_signal["status"] = "skipped_incompatible"
            ml_signal["model_version"] = active_ml.version_tag
            ml_signal["model_name"] = active_ml.model_name
            ml_signal["skipped_reason"] = "Model feature schema does not match live extractor."
        else:
            try:
                bundle = load_model_bundle(
                    active_ml.artifact_path,
                    expected_sha256=active_ml.artifact_sha256,
                )
                feature_map = extract_event_features(event_payload)
                vector = np.array([[float(feature_map[name]) for name in FEATURE_NAMES]], dtype=float)
                scaler = bundle.get("scaler")
                requires_scaling = bool(bundle.get("requires_scaling", False))
                X_input = scaler.transform(vector) if (requires_scaling and scaler is not None) else vector
                model = bundle["model"]

                proba = model.predict_proba(X_input)[0]
                pos_idx = list(model.classes_).index(1) if 1 in list(model.classes_) else -1
                threat_prob = round(float(proba[pos_idx] if pos_idx >= 0 else 0.0), 4)

                anomaly_score: float | None = None
                companion = get_latest_anomaly_model(db)
                if companion is not None and list(companion.feature_schema or []) == FEATURE_NAMES:
                    try:
                        comp_bundle = load_model_bundle(
                            companion.artifact_path,
                            expected_sha256=companion.artifact_sha256,
                        )
                        comp_scaler = comp_bundle.get("scaler")
                        comp_input = comp_scaler.transform(vector) if comp_scaler is not None else vector
                        anomaly_score = round(float(-comp_bundle["model"].decision_function(comp_input)[0]), 4)
                    except Exception:
                        anomaly_score = None

                attributions = compute_local_attributions(
                    model_family=bundle["model_family"],
                    model=model,
                    scaler=scaler,
                    feature_vector=vector,
                    feature_names=FEATURE_NAMES,
                    baseline_stats=bundle.get("baseline_stats"),
                    top_k=4,
                )

                ml_signal = {
                    "status": "scored",
                    "model_version": active_ml.version_tag,
                    "model_name": active_ml.model_name,
                    "threat_probability": threat_prob,
                    "anomaly_score": anomaly_score,
                    "scores_calibrated": bool(active_ml.scores_calibrated),
                    "top_attributions": attributions,
                    "skipped_reason": None,
                }
            except Exception as exc:
                ml_signal["status"] = "unavailable"
                ml_signal["model_version"] = active_ml.version_tag
                ml_signal["model_name"] = active_ml.model_name
                ml_signal["skipped_reason"] = str(exc)

    if ml_signal["status"] == "scored" and ml_signal["threat_probability"] is not None:
        prob = float(ml_signal["threat_probability"])
        ml_risk = int(round(prob * 100))
        blended = int(round(0.65 * rule_risk + 0.35 * ml_risk))
        # Preserve rule floor while letting high-confidence ML signals elevate borderline events
        fused_risk = min(100, max(rule_risk, blended))
        uncertainty = round(1.0 - abs(prob - 0.5) * 2.0, 3)
        mode = "hybrid_rule_plus_ml"
        explanation = (
            f"Rules [{'; '.join(rules_fired)}] scored {rule_risk}/100; "
            f"ML model {ml_signal['model_name']} ({ml_signal['model_version']}) predicted "
            f"{prob * 100:.1f}% threat probability -> fused risk {fused_risk}/100."
        )
    else:
        fused_risk = rule_risk
        uncertainty = 0.5
        mode = "rule_only_fallback"
        explanation = (
            f"Rules [{'; '.join(rules_fired)}] scored {rule_risk}/100 "
            f"(ML skipped: {ml_signal['status']})."
        )

    fused_severity = score_to_severity(fused_risk)
    detection_status = "detected" if fused_risk >= 68 else ("suspicious" if fused_risk >= 42 else "benign")
    response_status = "pending_review" if fused_risk >= 68 else "none"

    return {
        "mode": mode,
        "rule_risk_score": rule_risk,
        "fused_risk_score": fused_risk,
        "fused_severity": fused_severity,
        "detection_status": detection_status,
        "response_status": response_status,
        "uncertainty": uncertainty,
        "matched_rules": matched_rules,
        "ml_signal": ml_signal,
        "explanation": explanation,
    }

