from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..models import MLPredictionLog
from .features import FEATURE_NAMES
from .registry import get_active_supervised_model, get_latest_anomaly_model


def compute_model_monitoring(db: Session, recent_limit: int = 100) -> dict[str, Any]:
    """
    Compute live ML inference volume, analyst feedback accuracy/precision, and
    standardized feature mean-shift drift against the active model's training baseline.
    Returns zero fabricated numbers when no models or predictions exist.
    """
    active_model = get_active_supervised_model(db)
    anomaly_model = get_latest_anomaly_model(db)

    total_predictions = db.query(MLPredictionLog).count()
    recent_logs = (
        db.query(MLPredictionLog)
        .order_by(MLPredictionLog.created_at.desc(), MLPredictionLog.id.desc())
        .limit(recent_limit)
        .all()
    )

    feedback_counts = {
        "true_positive": 0,
        "false_positive": 0,
        "true_negative": 0,
        "false_negative": 0,
    }
    for row in recent_logs:
        if row.analyst_feedback in feedback_counts:
            feedback_counts[row.analyst_feedback] += 1

    reviewed_total = sum(feedback_counts.values())
    tp = feedback_counts["true_positive"]
    fp = feedback_counts["false_positive"]
    tn = feedback_counts["true_negative"]
    fn = feedback_counts["false_negative"]

    live_precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else None
    live_recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else None
    live_accuracy = round((tp + tn) / reviewed_total, 4) if reviewed_total > 0 else None

    avg_latency_ms = (
        round(sum(r.inference_latency_ms for r in recent_logs) / len(recent_logs), 3)
        if recent_logs
        else None
    )

    # Feature drift check comparing recent inference feature vectors to active model baseline stats
    drift_features: list[dict[str, Any]] = []
    drift_status = "no_baseline"
    baseline_stats = ((active_model.training_metadata or {}).get("baseline_stats") if active_model else None) or {}
    logs_with_features = [r for r in recent_logs if isinstance(r.feature_values, dict)]

    if baseline_stats and logs_with_features:
        max_z = 0.0
        for feat in FEATURE_NAMES:
            base = baseline_stats.get(feat)
            if not base:
                continue
            vals = [float(r.feature_values.get(feat, 0.0)) for r in logs_with_features]
            recent_mean = sum(vals) / len(vals)
            base_mean = float(base.get("mean", 0.0))
            base_std = max(float(base.get("std", 1e-6)), 1e-6)
            z_shift = abs(recent_mean - base_mean) / base_std
            max_z = max(max_z, z_shift)
            drift_features.append(
                {
                    "feature": feat,
                    "baseline_mean": round(base_mean, 4),
                    "recent_mean": round(recent_mean, 4),
                    "z_shift": round(z_shift, 3),
                    "status": "drift_warning" if z_shift >= 2.0 else "stable",
                }
            )
        drift_features.sort(key=lambda item: item["z_shift"], reverse=True)
        drift_status = "warning" if max_z >= 2.0 else "healthy"
    elif active_model is not None:
        drift_status = "awaiting_live_predictions"

    return {
        "has_active_model": active_model is not None,
        "active_model_name": active_model.model_name if active_model else None,
        "active_model_version": active_model.version_tag if active_model else None,
        "has_anomaly_model": anomaly_model is not None,
        "total_predictions": total_predictions,
        "recent_window_count": len(recent_logs),
        "avg_inference_latency_ms": avg_latency_ms,
        "feedback_summary": {
            **feedback_counts,
            "reviewed_total": reviewed_total,
            "live_precision": live_precision,
            "live_recall": live_recall,
            "live_accuracy": live_accuracy,
        },
        "drift_status": drift_status,
        "drift_features": drift_features[:8],
    }

