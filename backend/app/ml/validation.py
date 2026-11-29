from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from .features import FEATURE_NAMES


class DatasetValidationError(ValueError):
    """Raised when training or inference telemetry fails schema or class-balance checks."""


def validate_training_dataframe(
    X: pd.DataFrame,
    y: pd.Series,
    min_samples: int = 12,
) -> dict[str, Any]:
    """Verify schema parity, finiteness, sample count, and two-class diversity before training."""
    if list(X.columns) != FEATURE_NAMES:
        raise DatasetValidationError(
            f"Feature schema mismatch. Expected {FEATURE_NAMES}, got {list(X.columns)}."
        )

    if len(X) != len(y):
        raise DatasetValidationError("Feature matrix row count does not match label series length.")

    if len(X) < min_samples:
        raise DatasetValidationError(
            f"Insufficient training telemetry: found {len(X)} events, require at least {min_samples}."
        )

    if X.isna().any().any() or y.isna().any():
        raise DatasetValidationError("Dataset contains missing/NaN values after feature extraction.")

    numeric_vals = X.to_numpy(dtype=float)
    if not np.isfinite(numeric_vals).all():
        raise DatasetValidationError("Dataset contains non-finite (+/-inf) feature values.")

    unique_counts = y.value_counts().to_dict()
    pos_count = int(unique_counts.get(1, 0))
    neg_count = int(unique_counts.get(0, 0))
    if pos_count < 3 or neg_count < 3:
        raise DatasetValidationError(
            f"Insufficient class diversity for supervised split: threats={pos_count}, benign={neg_count} (need >= 3 each)."
        )

    zero_variance_features = [col for col in FEATURE_NAMES if float(X[col].std(ddof=0)) == 0.0]

    return {
        "row_count": int(len(X)),
        "feature_count": int(X.shape[1]),
        "positive_count": pos_count,
        "negative_count": neg_count,
        "positive_rate": round(pos_count / len(X), 4),
        "zero_variance_features": zero_variance_features,
        "validated": True,
    }

