from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from ..models import DatasetVersion
from .features import FEATURE_NAMES, build_training_dataset

FEATURE_SCHEMA_VERSION = "3.0.0"


def analyze_and_register_dataset(
    db: Session,
    created_by: str,
    provenance: str = "telemetry_history",
    min_samples: int = 12,
    deduplicate: bool = True,
    persist: bool = True,
) -> tuple[DatasetVersion | None, pd.DataFrame, pd.Series, pd.Series, dict[str, Any]]:
    """
    Build, inspect, deduplicate, and register a versioned dataset snapshot.
    Separates verified analyst/alert labels from heuristic telemetry weak labels.
    """
    X_df, y_series, ts_series, raw_meta = build_training_dataset(db)

    schema_compatible = list(X_df.columns) == FEATURE_NAMES
    missing_count = int(X_df.isna().sum().sum() + y_series.isna().sum())

    if len(X_df) > 0:
        dup_mask = X_df.duplicated(keep="first")
        duplicate_count = int(dup_mask.sum())
    else:
        dup_mask = pd.Series(dtype=bool)
        duplicate_count = 0

    if deduplicate and duplicate_count > 0:
        keep_mask = ~dup_mask
        X_clean = X_df.loc[keep_mask].reset_index(drop=True)
        y_clean = y_series.loc[keep_mask].reset_index(drop=True)
        ts_clean = ts_series.loc[keep_mask].reset_index(drop=True)
    else:
        X_clean = X_df.reset_index(drop=True)
        y_clean = y_series.reset_index(drop=True)
        ts_clean = ts_series.reset_index(drop=True)

    pos_count = int((y_clean == 1).sum()) if len(y_clean) else 0
    neg_count = int((y_clean == 0).sum()) if len(y_clean) else 0

    label_sources = raw_meta.get("label_sources") or {}
    verified_label_count = int(
        label_sources.get("analyst_feedback", 0) + label_sources.get("alert_disposition", 0)
    )
    weak_label_count = int(label_sources.get("telemetry_ground_truth", 0))

    readiness_reasons: list[str] = []
    if not schema_compatible:
        readiness_reasons.append("Feature schema mismatch against expected 3.0.0 schema.")
    if missing_count > 0:
        readiness_reasons.append(f"Detected {missing_count} missing/NaN value(s).")
    if len(X_clean) < min_samples:
        readiness_reasons.append(
            f"Insufficient deduplicated samples ({len(X_clean)} found, {min_samples} required)."
        )
    if pos_count < 3 or neg_count < 3:
        readiness_reasons.append(
            f"Insufficient class balance after deduplication (threats={pos_count}, benign={neg_count}; need >=3 each)."
        )
    if len(X_clean) > 0 and not np.isfinite(X_clean.to_numpy(dtype=float)).all():
        readiness_reasons.append("Dataset contains non-finite (+/-inf) values.")

    readiness_status = "ready" if not readiness_reasons else "insufficient_data"
    version_tag = f"ds_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

    quality_report: dict[str, Any] = {
        "schema_version": FEATURE_SCHEMA_VERSION,
        "schema_compatible": schema_compatible,
        "raw_row_count": int(len(X_df)),
        "deduplicated_row_count": int(len(X_clean)),
        "duplicate_count": duplicate_count,
        "missing_value_count": missing_count,
        "positive_count": pos_count,
        "negative_count": neg_count,
        "positive_rate": round(pos_count / max(len(X_clean), 1), 4) if len(X_clean) else 0.0,
        "verified_label_count": verified_label_count,
        "weak_label_count": weak_label_count,
        "label_sources": label_sources,
        "excluded_leakage_columns": raw_meta.get("excluded_leakage_columns", []),
        "readiness_status": readiness_status,
        "readiness_reasons": readiness_reasons,
    }

    ds_row: DatasetVersion | None = None
    if persist:
        ds_row = DatasetVersion(
            version_tag=version_tag,
            provenance=provenance,
            schema_version=FEATURE_SCHEMA_VERSION,
            row_count=int(len(X_clean)),
            duplicate_count=duplicate_count,
            missing_value_count=missing_count,
            positive_count=pos_count,
            negative_count=neg_count,
            verified_label_count=verified_label_count,
            weak_label_count=weak_label_count,
            readiness_status=readiness_status,
            quality_report=quality_report,
            created_by=created_by,
        )
        db.add(ds_row)
        db.commit()
        db.refresh(ds_row)

    enriched_meta = {
        **raw_meta,
        "dataset_version": version_tag,
        "schema_version": FEATURE_SCHEMA_VERSION,
        "duplicate_count": duplicate_count,
        "deduplicated_row_count": int(len(X_clean)),
        "verified_label_count": verified_label_count,
        "weak_label_count": weak_label_count,
        "readiness_status": readiness_status,
    }
    return ds_row, X_clean, y_clean, ts_clean, enriched_meta

