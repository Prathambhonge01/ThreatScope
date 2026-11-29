from __future__ import annotations

from typing import Any

import pandas as pd
from sklearn.preprocessing import StandardScaler

from .features import FEATURE_NAMES


def time_and_group_aware_split(
    X: pd.DataFrame,
    y: pd.Series,
    timestamps: pd.Series,
    test_ratio: float = 0.25,
) -> dict[str, Any]:
    """
    Chronological time-aware train/test split so no future events leak into training.
    Ensures both train and test partitions retain at least 1 positive and 1 negative sample
    when mathematically feasible within strict chronological ordering.
    """
    order = timestamps.argsort(kind="mergesort")
    X_sorted = X.iloc[order].reset_index(drop=True)
    y_sorted = y.iloc[order].reset_index(drop=True)
    ts_sorted = timestamps.iloc[order].reset_index(drop=True)

    n = len(X_sorted)
    proposed_split = max(4, min(n - 3, int(round(n * (1.0 - test_ratio)))))

    # Search outward from proposed_split while keeping strict chronological order
    chosen_split = proposed_split
    for offset in range(0, n):
        for candidate in (proposed_split - offset, proposed_split + offset):
            if 4 <= candidate <= n - 3:
                y_tr = y_sorted.iloc[:candidate]
                y_te = y_sorted.iloc[candidate:]
                if y_tr.nunique() == 2 and y_te.nunique() == 2:
                    chosen_split = candidate
                    break
        else:
            continue
        break

    X_train = X_sorted.iloc[:chosen_split].copy()
    y_train = y_sorted.iloc[:chosen_split].copy()
    X_test = X_sorted.iloc[chosen_split:].copy()
    y_test = y_sorted.iloc[chosen_split:].copy()

    train_max_ts = ts_sorted.iloc[chosen_split - 1]
    test_min_ts = ts_sorted.iloc[chosen_split]

    return {
        "X_train": X_train,
        "y_train": y_train,
        "X_test": X_test,
        "y_test": y_test,
        "split_index": int(chosen_split),
        "train_count": int(len(X_train)),
        "test_count": int(len(X_test)),
        "train_positive": int((y_train == 1).sum()),
        "test_positive": int((y_test == 1).sum()),
        "train_max_timestamp": train_max_ts.isoformat() if hasattr(train_max_ts, "isoformat") else str(train_max_ts),
        "test_min_timestamp": test_min_ts.isoformat() if hasattr(test_min_ts, "isoformat") else str(test_min_ts),
        "chronological_no_future_leakage": bool(train_max_ts <= test_min_ts),
    }


def fit_feature_scaler(X_train: pd.DataFrame) -> tuple[StandardScaler, dict[str, dict[str, float]]]:
    """Fit StandardScaler strictly on the training split and compute baseline feature stats for drift monitoring."""
    scaler = StandardScaler()
    scaler.fit(X_train[FEATURE_NAMES].to_numpy(dtype=float))

    baseline_stats: dict[str, dict[str, float]] = {}
    for col in FEATURE_NAMES:
        series = X_train[col].astype(float)
        baseline_stats[col] = {
            "mean": round(float(series.mean()), 6),
            "std": round(float(max(series.std(ddof=0), 1e-6)), 6),
        }
    return scaler, baseline_stats

