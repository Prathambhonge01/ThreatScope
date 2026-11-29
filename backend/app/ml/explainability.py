from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.preprocessing import StandardScaler


def compute_global_feature_importances(
    model_family: str,
    model: Any,
    feature_names: list[str],
    baseline_stats: dict[str, dict[str, float]] | None = None,
) -> list[dict[str, Any]]:
    """Return sorted global feature importances grounded in actual model parameters."""
    items: list[dict[str, Any]] = []
    if model_family == "logistic_regression" and hasattr(model, "coef_"):
        coefs = model.coef_[0]
        total = float(np.sum(np.abs(coefs))) or 1.0
        for name, coef in zip(feature_names, coefs):
            items.append(
                {
                    "feature": name,
                    "importance": round(float(abs(coef) / total), 4),
                    "coefficient": round(float(coef), 4),
                    "direction": "increases_threat" if coef >= 0 else "reduces_threat",
                }
            )
    elif model_family == "random_forest" and hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
        for name, imp in zip(feature_names, importances):
            items.append(
                {
                    "feature": name,
                    "importance": round(float(imp), 4),
                    "direction": "gini_split_importance",
                }
            )
    else:
        # Unsupervised Isolation Forest splits randomly; show split variance proxy from training std or equal weights
        for name in feature_names:
            items.append(
                {
                    "feature": name,
                    "importance": round(1.0 / max(len(feature_names), 1), 4),
                    "direction": "unsupervised_isolation_split",
                }
            )

    items.sort(key=lambda x: x["importance"], reverse=True)
    return items


def compute_local_attributions(
    model_family: str,
    model: Any,
    scaler: StandardScaler | None,
    feature_vector: np.ndarray,
    feature_names: list[str],
    baseline_stats: dict[str, dict[str, float]] | None = None,
    top_k: int = 6,
) -> list[dict[str, Any]]:
    """
    Compute per-prediction feature attributions for a single feature vector (1 x D).
    - Logistic Regression: exact standardized linear contribution coef_i * z_i.
    - Random Forest: tree-importance weighted z-score deviation (exact model importances * standardized shift).
    - Isolation Forest: standardized deviation from training baseline mean.
    """
    raw_row = feature_vector[0]
    scaled_row = scaler.transform(feature_vector)[0] if scaler is not None else raw_row

    attributions: list[dict[str, Any]] = []
    if model_family == "logistic_regression" and hasattr(model, "coef_"):
        coefs = model.coef_[0]
        method = "linear_log_odds_contribution"
        for idx, name in enumerate(feature_names):
            contrib = float(coefs[idx] * scaled_row[idx])
            attributions.append(
                {
                    "feature": name,
                    "value": round(float(raw_row[idx]), 4),
                    "contribution": round(contrib, 4),
                    "abs_contribution": round(abs(contrib), 4),
                    "direction": "toward_threat" if contrib >= 0 else "toward_benign",
                    "method": method,
                }
            )
    elif model_family == "random_forest" and hasattr(model, "feature_importances_"):
        importances = model.feature_importances_
        method = "tree_importance_weighted_deviation"
        for idx, name in enumerate(feature_names):
            z_val = float(scaled_row[idx])
            # Directional magnitude weighted by actual RF split importance
            contrib = float(importances[idx] * z_val)
            attributions.append(
                {
                    "feature": name,
                    "value": round(float(raw_row[idx]), 4),
                    "contribution": round(contrib, 4),
                    "abs_contribution": round(abs(contrib), 4),
                    "direction": "elevated_signal" if z_val >= 0 else "below_baseline",
                    "method": method,
                }
            )
    else:
        method = "standardized_baseline_deviation"
        for idx, name in enumerate(feature_names):
            z_val = float(scaled_row[idx])
            attributions.append(
                {
                    "feature": name,
                    "value": round(float(raw_row[idx]), 4),
                    "contribution": round(z_val, 4),
                    "abs_contribution": round(abs(z_val), 4),
                    "direction": "anomalous_deviation" if abs(z_val) >= 1.0 else "near_baseline",
                    "method": method,
                }
            )

    attributions.sort(key=lambda item: item["abs_contribution"], reverse=True)
    return attributions[:top_k]

