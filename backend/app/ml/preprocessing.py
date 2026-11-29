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


def chronological_three_way_split(
    X: pd.DataFrame,
    y: pd.Series,
    timestamps: pd.Series,
    val_ratio: float = 0.20,
    test_ratio: float = 0.20,
) -> dict[str, Any]:
    """
    Chronological 3-way split (train -> validation -> final test) so model selection happens
    strictly on validation data and the final test partition stays untouched until final evaluation.
    """
    order = timestamps.argsort(kind="mergesort")
    X_sorted = X.iloc[order].reset_index(drop=True)
    y_sorted = y.iloc[order].reset_index(drop=True)
    ts_sorted = timestamps.iloc[order].reset_index(drop=True)
    n = len(X_sorted)

    target_i = max(4, int(round(n * (1.0 - val_ratio - test_ratio))))
    target_j = max(target_i + 2, min(n - 2, int(round(n * (1.0 - test_ratio)))))

    best_pair: tuple[int, int] | None = None
    best_dist = 10**9
    for i in range(4, n - 3):
        if y_sorted.iloc[:i].nunique() < 2:
            continue
        for j in range(i + 2, n - 1):
            if y_sorted.iloc[i:j].nunique() == 2 and y_sorted.iloc[j:].nunique() == 2:
                dist = abs(i - target_i) + abs(j - target_j)
                if dist < best_dist:
                    best_dist = dist
                    best_pair = (i, j)

    if best_pair is not None:
        i, j = best_pair
        X_train, y_train = X_sorted.iloc[:i].copy(), y_sorted.iloc[:i].copy()
        X_val, y_val = X_sorted.iloc[i:j].copy(), y_sorted.iloc[i:j].copy()
        X_test, y_test = X_sorted.iloc[j:].copy(), y_sorted.iloc[j:].copy()
        train_max = ts_sorted.iloc[i - 1]
        val_min, val_max = ts_sorted.iloc[i], ts_sorted.iloc[j - 1]
        test_min = ts_sorted.iloc[j]
        return {
            "X_train": X_train,
            "y_train": y_train,
            "X_val": X_val,
            "y_val": y_val,
            "X_test": X_test,
            "y_test": y_test,
            "three_way_feasible": True,
            "train_count": int(len(X_train)),
            "val_count": int(len(X_val)),
            "test_count": int(len(X_test)),
            "train_positive": int((y_train == 1).sum()),
            "val_positive": int((y_val == 1).sum()),
            "test_positive": int((y_test == 1).sum()),
            "train_max_timestamp": train_max.isoformat() if hasattr(train_max, "isoformat") else str(train_max),
            "val_min_timestamp": val_min.isoformat() if hasattr(val_min, "isoformat") else str(val_min),
            "val_max_timestamp": val_max.isoformat() if hasattr(val_max, "isoformat") else str(val_max),
            "test_min_timestamp": test_min.isoformat() if hasattr(test_min, "isoformat") else str(test_min),
            "chronological_no_future_leakage": bool(train_max <= val_min and val_max <= test_min),
        }

    # Fallback when class counts are too small for 3 distinct 2-class partitions
    two_way = time_and_group_aware_split(X_sorted, y_sorted, ts_sorted, test_ratio=val_ratio + test_ratio)
    return {
        "X_train": two_way["X_train"],
        "y_train": two_way["y_train"],
        "X_val": two_way["X_test"],
        "y_val": two_way["y_test"],
        "X_test": two_way["X_test"],
        "y_test": two_way["y_test"],
        "three_way_feasible": False,
        "train_count": two_way["train_count"],
        "val_count": two_way["test_count"],
        "test_count": two_way["test_count"],
        "train_positive": two_way["train_positive"],
        "val_positive": two_way["test_positive"],
        "test_positive": two_way["test_positive"],
        "train_max_timestamp": two_way["train_max_timestamp"],
        "val_min_timestamp": two_way["test_min_timestamp"],
        "val_max_timestamp": two_way["test_min_timestamp"],
        "test_min_timestamp": two_way["test_min_timestamp"],
        "chronological_no_future_leakage": two_way["chronological_no_future_leakage"],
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
