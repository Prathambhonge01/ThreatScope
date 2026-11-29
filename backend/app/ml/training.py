from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sqlalchemy.orm import Session

from ..models import MLModelVersion
from .evaluation import evaluate_isolation_forest, evaluate_supervised_model
from .explainability import compute_global_feature_importances
from .features import FEATURE_NAMES, build_training_dataset
from .preprocessing import fit_feature_scaler, time_and_group_aware_split
from .registry import save_model_bundle
from .validation import validate_training_dataframe


def train_ml_pipeline(
    db: Session,
    created_by: str,
    test_ratio: float = 0.25,
    random_state: int = 42,
    contamination: float = 0.18,
    min_samples: int = 12,
) -> list[MLModelVersion]:
    """
    Execute end-to-end leak-free training and evaluation across 3 real models:
      1. Logistic Regression baseline (supervised binary)
      2. Random Forest classifier (supervised binary)
      3. Isolation Forest anomaly detector (unsupervised outlier ranking, scores_calibrated=False)
    Automatically activates the strongest supervised model by held-out F1 / PR-AUC.
    """
    X_df, y_series, ts_series, dataset_meta = build_training_dataset(db)
    validation_summary = validate_training_dataframe(X_df, y_series, min_samples=min_samples)

    split = time_and_group_aware_split(X_df, y_series, ts_series, test_ratio=test_ratio)
    X_train_df = split["X_train"]
    y_train = split["y_train"].to_numpy(dtype=int)
    X_test_df = split["X_test"]
    y_test = split["y_test"].to_numpy(dtype=int)

    scaler, baseline_stats = fit_feature_scaler(X_train_df)
    X_train_scaled = scaler.transform(X_train_df[FEATURE_NAMES].to_numpy(dtype=float))
    X_test_scaled = scaler.transform(X_test_df[FEATURE_NAMES].to_numpy(dtype=float))
    X_train_raw = X_train_df[FEATURE_NAMES].to_numpy(dtype=float)
    X_test_raw = X_test_df[FEATURE_NAMES].to_numpy(dtype=float)

    run_stamp = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

    common_metadata: dict[str, Any] = {
        "dataset": dataset_meta,
        "validation": validation_summary,
        "split": {
            "strategy": "chronological_time_aware",
            "test_ratio": test_ratio,
            "train_count": split["train_count"],
            "test_count": split["test_count"],
            "train_positive": split["train_positive"],
            "test_positive": split["test_positive"],
            "train_max_timestamp": split["train_max_timestamp"],
            "test_min_timestamp": split["test_min_timestamp"],
            "chronological_no_future_leakage": split["chronological_no_future_leakage"],
        },
        "baseline_stats": baseline_stats,
        "random_state": random_state,
    }

    # 1. Logistic Regression baseline
    lr_model = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=random_state,
    )
    lr_model.fit(X_train_scaled, y_train)
    lr_metrics = evaluate_supervised_model(lr_model, X_test_scaled, y_test)
    lr_importances = compute_global_feature_importances("logistic_regression", lr_model, FEATURE_NAMES, baseline_stats)
    lr_tag = f"lr_baseline_{run_stamp}"
    lr_artifact = save_model_bundle(
        lr_tag,
        {
            "model_family": "logistic_regression",
            "model": lr_model,
            "scaler": scaler,
            "requires_scaling": True,
            "feature_names": FEATURE_NAMES,
            "baseline_stats": baseline_stats,
        },
    )

    # 2. Random Forest Classifier
    rf_model = RandomForestClassifier(
        n_estimators=120,
        max_depth=8,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
    )
    rf_model.fit(X_train_raw, y_train)
    rf_metrics = evaluate_supervised_model(rf_model, X_test_raw, y_test)
    rf_importances = compute_global_feature_importances("random_forest", rf_model, FEATURE_NAMES, baseline_stats)
    rf_tag = f"rf_classifier_{run_stamp}"
    rf_artifact = save_model_bundle(
        rf_tag,
        {
            "model_family": "random_forest",
            "model": rf_model,
            "scaler": scaler,  # Stored for standardized local attribution deviations
            "requires_scaling": False,
            "feature_names": FEATURE_NAMES,
            "baseline_stats": baseline_stats,
        },
    )

    # 3. Isolation Forest Anomaly Detector (fit primarily on benign traffic if sufficient samples exist)
    benign_mask = y_train == 0
    X_iso_train = X_train_scaled[benign_mask] if int(benign_mask.sum()) >= 6 else X_train_scaled
    iso_model = IsolationForest(
        n_estimators=120,
        contamination=contamination,
        random_state=random_state,
    )
    iso_model.fit(X_iso_train)
    iso_metrics = evaluate_isolation_forest(iso_model, X_test_scaled, y_test)
    iso_importances = compute_global_feature_importances("isolation_forest", iso_model, FEATURE_NAMES, baseline_stats)
    iso_tag = f"iso_anomaly_{run_stamp}"
    iso_artifact = save_model_bundle(
        iso_tag,
        {
            "model_family": "isolation_forest",
            "model": iso_model,
            "scaler": scaler,
            "requires_scaling": True,
            "feature_names": FEATURE_NAMES,
            "baseline_stats": baseline_stats,
        },
    )

    # Deactivate previous active supervised models before activating the winner
    existing_active = (
        db.query(MLModelVersion)
        .filter(MLModelVersion.task_type == "supervised_binary", MLModelVersion.is_active.is_(True))
        .all()
    )
    for row in existing_active:
        row.is_active = False

    lr_score = (lr_metrics["f1"], lr_metrics.get("pr_auc") or 0.0)
    rf_score = (rf_metrics["f1"], rf_metrics.get("pr_auc") or 0.0)
    rf_wins = rf_score >= lr_score

    lr_row = MLModelVersion(
        version_tag=lr_tag,
        model_name="Logistic Regression Baseline",
        model_family="logistic_regression",
        task_type="supervised_binary",
        status="active" if not rf_wins else "ready",
        is_active=not rf_wins,
        scores_calibrated=True,
        artifact_path=lr_artifact,
        feature_schema=FEATURE_NAMES,
        training_metadata=common_metadata,
        metrics=lr_metrics,
        feature_importances=lr_importances,
        created_by=created_by,
    )
    rf_row = MLModelVersion(
        version_tag=rf_tag,
        model_name="Random Forest Classifier",
        model_family="random_forest",
        task_type="supervised_binary",
        status="active" if rf_wins else "ready",
        is_active=rf_wins,
        scores_calibrated=True,
        artifact_path=rf_artifact,
        feature_schema=FEATURE_NAMES,
        training_metadata=common_metadata,
        metrics=rf_metrics,
        feature_importances=rf_importances,
        created_by=created_by,
    )
    iso_row = MLModelVersion(
        version_tag=iso_tag,
        model_name="Isolation Forest Anomaly",
        model_family="isolation_forest",
        task_type="unsupervised_anomaly",
        status="ready",
        is_active=False,
        scores_calibrated=False,
        artifact_path=iso_artifact,
        feature_schema=FEATURE_NAMES,
        training_metadata={
            **common_metadata,
            "iso_train_samples": int(len(X_iso_train)),
            "contamination": contamination,
        },
        metrics=iso_metrics,
        feature_importances=iso_importances,
        created_by=created_by,
    )

    db.add_all([lr_row, rf_row, iso_row])
    db.commit()
    for row in (lr_row, rf_row, iso_row):
        db.refresh(row)
    return [lr_row, rf_row, iso_row]

