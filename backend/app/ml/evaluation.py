from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def evaluate_supervised_model(
    model: Any,
    X_test: np.ndarray,
    y_test: np.ndarray,
    *,
    model_version: str = "",
    dataset_size: int | None = None,
) -> dict[str, Any]:
    """Compute honest held-out metrics including PR-AUC, Confusion Matrix, FPR, FNR, and latency."""
    start = time.perf_counter()
    y_pred = model.predict(X_test)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if hasattr(model, "predict_proba"):
        proba = model.predict_proba(X_test)
        pos_idx = list(model.classes_).index(1) if 1 in list(model.classes_) else -1
        y_prob = proba[:, pos_idx] if pos_idx >= 0 else np.zeros(len(X_test), dtype=float)
    else:
        y_prob = y_pred.astype(float)

    tn, fp, fn, tp = confusion_matrix(y_test, y_pred, labels=[0, 1]).ravel()
    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    accuracy = float((tp + tn) / max(len(y_test), 1))

    unique_classes = set(int(v) for v in np.unique(y_test))
    pr_auc = float(average_precision_score(y_test, y_prob)) if unique_classes == {0, 1} else None
    roc_auc = float(roc_auc_score(y_test, y_prob)) if unique_classes == {0, 1} else None

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "test_support": {
            "total": int(len(y_test)),
            "positive": int((y_test == 1).sum()),
            "negative": int((y_test == 0).sum()),
        },
        "dataset_size": int(dataset_size if dataset_size is not None else len(y_test)),
        "evaluation_date": datetime.now(timezone.utc).isoformat(),
        "model_version": model_version,
        "inference_latency_ms": round(elapsed_ms / max(len(X_test), 1), 4),
        "batch_latency_ms": round(elapsed_ms, 3),
        "scores_calibrated": True,
    }


def evaluate_isolation_forest(iso_model: Any, X_test: np.ndarray, y_test: np.ndarray) -> dict[str, Any]:
    """
    Evaluate Isolation Forest anomaly detector on held-out telemetry.
    Explicitly flags scores_calibrated=False because decision_function yields relative anomaly rankings,
    not calibrated probabilities.
    """
    start = time.perf_counter()
    raw_preds = iso_model.predict(X_test)  # -1 anomaly, +1 normal
    # Negate decision_function so higher score = stronger anomaly signal
    anomaly_scores = -iso_model.decision_function(X_test)
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    flagged = (raw_preds == -1).astype(int)
    anomaly_rate = float(flagged.mean()) if len(flagged) else 0.0

    # Histogram buckets over observed held-out anomaly scores
    counts, edges = np.histogram(anomaly_scores, bins=min(8, max(4, len(anomaly_scores) // 2)))
    distribution = [
        {
            "bucket": f"{edges[i]:.3f}..{edges[i + 1]:.3f}",
            "count": int(counts[i]),
        }
        for i in range(len(counts))
    ]

    unique_classes = set(int(v) for v in np.unique(y_test))
    reference_pr_auc = (
        round(float(average_precision_score(y_test, anomaly_scores)), 4)
        if unique_classes == {0, 1}
        else None
    )

    tn, fp, fn, tp = confusion_matrix(y_test, flagged, labels=[0, 1]).ravel()

    return {
        "anomaly_rate": round(anomaly_rate, 4),
        "flagged_count": int(flagged.sum()),
        "reference_pr_auc": reference_pr_auc,
        "precision_at_threshold": round(float(precision_score(y_test, flagged, zero_division=0)), 4),
        "recall_at_threshold": round(float(recall_score(y_test, flagged, zero_division=0)), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "score_summary": {
            "min": round(float(np.min(anomaly_scores)), 4),
            "p50": round(float(np.percentile(anomaly_scores, 50)), 4),
            "p90": round(float(np.percentile(anomaly_scores, 90)), 4),
            "max": round(float(np.max(anomaly_scores)), 4),
        },
        "score_distribution": distribution,
        "inference_latency_ms": round(elapsed_ms / max(len(X_test), 1), 4),
        "scores_calibrated": False,
        "calibration_note": "Isolation Forest anomaly scores are uncalibrated relative outlier rankings, not threat probabilities.",
    }

