from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sqlalchemy.orm import Session

from ..models import MLModelVersion
from .datasets import FEATURE_SCHEMA_VERSION, analyze_and_register_dataset
from .evaluation import evaluate_isolation_forest, evaluate_supervised_model
from .explainability import compute_global_feature_importances
from .features import FEATURE_NAMES
from .preprocessing import chronological_three_way_split, fit_feature_scaler
from .registry import save_model_bundle
from .validation import validate_training_dataframe

ProgressHook = Optional[Callable[[str, int, str, str], None]]


class TrainingCancelledError(RuntimeError):
    """Raised when an operator cancels an active background training job."""


def train_ml_pipeline(
    db: Session,
    created_by: str,
    test_ratio: float = 0.25,
    random_state: int = 42,
    contamination: float = 0.18,
    min_samples: int = 12,
    progress_hook: ProgressHook = None,
    is_cancelled: Optional[Callable[[], bool]] = None,
) -> list[MLModelVersion]:
    """
    Execute end-to-end leak-free ML training and evaluation:
      1. Register & deduplicate dataset snapshot (tracking verified vs weak labels)
      2. Chronological 3-way split (train / validation / untouched final test)
      3. Train Logistic Regression, Random Forest, and Isolation Forest
      4. Select winner strictly on validation metrics, then evaluate final untouched test metrics
      5. Persist joblib bundles with SHA-256 integrity digests
    """
    def notify(status: str, pct: int, msg: str, ds_ver: str = "") -> None:
        if is_cancelled is not None and is_cancelled():
            raise TrainingCancelledError("Training job cancelled by operator.")
        if progress_hook is not None:
            progress_hook(status, pct, msg, ds_ver)

    notify("validating", 15, "Building & deduplicating dataset snapshot...", "")
    ds_row, X_df, y_series, ts_series, dataset_meta = analyze_and_register_dataset(
        db,
        created_by=created_by,
        provenance="telemetry_history",
        min_samples=min_samples,
        deduplicate=True,
        persist=True,
    )
    ds_version = ds_row.version_tag if ds_row else dataset_meta.get("dataset_version", "")

    validation_summary = validate_training_dataframe(X_df, y_series, min_samples=min_samples)

    val_ratio = max(0.15, min(0.25, test_ratio * 0.8))
    final_test_ratio = max(0.15, min(0.25, test_ratio * 0.8))
    split = chronological_three_way_split(
        X_df,
        y_series,
        ts_series,
        val_ratio=val_ratio,
        test_ratio=final_test_ratio,
    )
    X_train_df = split["X_train"]
    y_train = split["y_train"].to_numpy(dtype=int)
    X_val_df = split["X_val"]
    y_val = split["y_val"].to_numpy(dtype=int)
    X_test_df = split["X_test"]
    y_test = split["y_test"].to_numpy(dtype=int)

    notify("training", 35, "Fitting scaler on training partition only...", ds_version)
    scaler, baseline_stats = fit_feature_scaler(X_train_df)
    X_train_scaled = scaler.transform(X_train_df[FEATURE_NAMES].to_numpy(dtype=float))
    X_val_scaled = scaler.transform(X_val_df[FEATURE_NAMES].to_numpy(dtype=float))
    X_test_scaled = scaler.transform(X_test_df[FEATURE_NAMES].to_numpy(dtype=float))
    X_train_raw = X_train_df[FEATURE_NAMES].to_numpy(dtype=float)
    X_val_raw = X_val_df[FEATURE_NAMES].to_numpy(dtype=float)
    X_test_raw = X_test_df[FEATURE_NAMES].to_numpy(dtype=float)

    run_stamp = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    total_dataset_size = int(len(X_df))

    common_metadata: dict[str, Any] = {
        "dataset": dataset_meta,
        "dataset_version": ds_version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "validation": validation_summary,
        "split": {
            "strategy": "chronological_three_way" if split["three_way_feasible"] else "chronological_two_way_fallback",
            "three_way_feasible": split["three_way_feasible"],
            "test_ratio": test_ratio,
            "train_count": split["train_count"],
            "val_count": split["val_count"],
            "test_count": split["test_count"],
            "train_positive": split["train_positive"],
            "val_positive": split["val_positive"],
            "test_positive": split["test_positive"],
            "train_max_timestamp": split["train_max_timestamp"],
            "val_min_timestamp": split["val_min_timestamp"],
            "val_max_timestamp": split["val_max_timestamp"],
            "test_min_timestamp": split["test_min_timestamp"],
            "chronological_no_future_leakage": split["chronological_no_future_leakage"],
        },
        "baseline_stats": baseline_stats,
        "random_state": random_state,
    }

    # 1. Logistic Regression baseline
    notify("training", 50, "Training Logistic Regression baseline...", ds_version)
    lr_tag = f"lr_baseline_{run_stamp}"
    lr_model = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=random_state,
    )
    lr_model.fit(X_train_scaled, y_train)
    lr_val_metrics = evaluate_supervised_model(
        lr_model, X_val_scaled, y_val, model_version=lr_tag, dataset_size=total_dataset_size
    )
    lr_metrics = evaluate_supervised_model(
        lr_model, X_test_scaled, y_test, model_version=lr_tag, dataset_size=total_dataset_size
    )
    lr_importances = compute_global_feature_importances("logistic_regression", lr_model, FEATURE_NAMES, baseline_stats)
    lr_artifact, lr_sha = save_model_bundle(
        lr_tag,
        {
            "model_family": "logistic_regression",
            "model": lr_model,
            "scaler": scaler,
            "requires_scaling": True,
            "feature_names": FEATURE_NAMES,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "baseline_stats": baseline_stats,
        },
    )

    # 2. Random Forest Classifier
    notify("training", 70, "Training Random Forest classifier...", ds_version)
    rf_tag = f"rf_classifier_{run_stamp}"
    rf_model = RandomForestClassifier(
        n_estimators=120,
        max_depth=8,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
    )
    rf_model.fit(X_train_raw, y_train)
    rf_val_metrics = evaluate_supervised_model(
        rf_model, X_val_raw, y_val, model_version=rf_tag, dataset_size=total_dataset_size
    )
    rf_metrics = evaluate_supervised_model(
        rf_model, X_test_raw, y_test, model_version=rf_tag, dataset_size=total_dataset_size
    )
    rf_importances = compute_global_feature_importances("random_forest", rf_model, FEATURE_NAMES, baseline_stats)
    rf_artifact, rf_sha = save_model_bundle(
        rf_tag,
        {
            "model_family": "random_forest",
            "model": rf_model,
            "scaler": scaler,
            "requires_scaling": False,
            "feature_names": FEATURE_NAMES,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "baseline_stats": baseline_stats,
        },
    )

    # 3. Isolation Forest Anomaly Detector
    notify("evaluating", 85, "Training Isolation Forest & running final test evaluation...", ds_version)
    iso_tag = f"iso_anomaly_{run_stamp}"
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
    iso_artifact, iso_sha = save_model_bundle(
        iso_tag,
        {
            "model_family": "isolation_forest",
            "model": iso_model,
            "scaler": scaler,
            "requires_scaling": True,
            "feature_names": FEATURE_NAMES,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "baseline_stats": baseline_stats,
        },
    )

    # Select winning supervised model strictly from validation metrics (final test stays untouched for selection)
    existing_active = (
        db.query(MLModelVersion)
        .filter(MLModelVersion.task_type == "supervised_binary", MLModelVersion.is_active.is_(True))
        .all()
    )
    for row in existing_active:
        row.is_active = False
        if row.status == "active":
            row.status = "ready"

    lr_val_score = (lr_val_metrics["f1"], lr_val_metrics.get("pr_auc") or 0.0)
    rf_val_score = (rf_val_metrics["f1"], rf_val_metrics.get("pr_auc") or 0.0)
    rf_wins = rf_val_score >= lr_val_score

    lr_row = MLModelVersion(
        version_tag=lr_tag,
        model_name="Logistic Regression Baseline",
        model_family="logistic_regression",
        task_type="supervised_binary",
        status="active" if not rf_wins else "ready",
        is_active=not rf_wins,
        scores_calibrated=True,
        artifact_path=lr_artifact,
        artifact_sha256=lr_sha,
        dataset_version=ds_version,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_schema=FEATURE_NAMES,
        training_metadata={
            **common_metadata,
            "validation_metrics": lr_val_metrics,
            "selection_basis": "validation_partition_only",
            "hyperparameters": {"max_iter": 1000, "class_weight": "balanced", "random_state": random_state},
        },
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
        artifact_sha256=rf_sha,
        dataset_version=ds_version,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_schema=FEATURE_NAMES,
        training_metadata={
            **common_metadata,
            "validation_metrics": rf_val_metrics,
            "selection_basis": "validation_partition_only",
            "hyperparameters": {
                "n_estimators": 120,
                "max_depth": 8,
                "min_samples_leaf": 2,
                "class_weight": "balanced",
                "random_state": random_state,
            },
        },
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
        artifact_sha256=iso_sha,
        dataset_version=ds_version,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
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

    notify("completed", 100, "Models trained, verified with SHA-256, and registered.", ds_version)
    return [lr_row, rf_row, iso_row]
