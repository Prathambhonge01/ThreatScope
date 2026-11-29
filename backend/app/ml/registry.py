from __future__ import annotations

import hashlib
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import joblib
from sqlalchemy.orm import Session

from ..models import MLModelVersion


def get_artifact_dir() -> Path:
    custom = os.getenv("ML_ARTIFACT_DIR")
    if custom:
        path = Path(custom)
    elif os.getenv("VERCEL"):
        path = Path("/tmp/threatscope_ml_artifacts")
    else:
        path = Path(__file__).resolve().parents[2] / "ml_artifacts"
    path.mkdir(parents=True, exist_ok=True)
    return path


def compute_file_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def save_model_bundle(version_tag: str, bundle: dict[str, Any]) -> tuple[str, str]:
    artifact_dir = get_artifact_dir()
    target = artifact_dir / f"{version_tag}.joblib"
    joblib.dump(bundle, target)
    return str(target), compute_file_sha256(target)


@lru_cache(maxsize=4)
def _load_verified_bundle_cached(resolved_path: str, mtime_ns: int, expected_sha256: str) -> dict[str, Any]:
    path = Path(resolved_path)
    if expected_sha256:
        actual = compute_file_sha256(path)
        if actual != expected_sha256:
            raise RuntimeError(
                f"ML artifact integrity verification failed for '{path.name}' (SHA-256 mismatch)."
            )
    return joblib.load(path)


def clear_model_bundle_cache() -> None:
    """Clear bounded in-memory ML artifact cache."""
    _load_verified_bundle_cached.cache_clear()


def load_model_bundle(artifact_path: str, expected_sha256: str = "") -> dict[str, Any]:
    path = Path(artifact_path)
    if not path.exists():
        raise FileNotFoundError(f"ML model artifact not found at '{artifact_path}'. Retrain models to regenerate.")
    mtime_ns = path.stat().st_mtime_ns
    return _load_verified_bundle_cached(str(path.resolve()), mtime_ns, expected_sha256)


def list_model_versions(db: Session) -> list[MLModelVersion]:
    return db.query(MLModelVersion).order_by(MLModelVersion.created_at.desc(), MLModelVersion.id.desc()).all()


def get_active_supervised_model(db: Session) -> MLModelVersion | None:
    return (
        db.query(MLModelVersion)
        .filter(
            MLModelVersion.task_type == "supervised_binary",
            MLModelVersion.is_active.is_(True),
        )
        .order_by(MLModelVersion.id.desc())
        .first()
    )


def get_latest_anomaly_model(db: Session) -> MLModelVersion | None:
    return (
        db.query(MLModelVersion)
        .filter(MLModelVersion.task_type == "unsupervised_anomaly")
        .order_by(MLModelVersion.id.desc())
        .first()
    )


def activate_model_version(db: Session, version_id: int) -> MLModelVersion:
    target = db.query(MLModelVersion).filter(MLModelVersion.id == version_id).first()
    if not target:
        raise ValueError(f"Model version {version_id} not found")
    if target.task_type != "supervised_binary":
        raise ValueError("Only supervised binary classifiers can be promoted as the primary active detector.")

    siblings = db.query(MLModelVersion).filter(MLModelVersion.task_type == "supervised_binary").all()
    for row in siblings:
        row.is_active = row.id == target.id
        if row.id == target.id:
            row.status = "active"
        elif row.status == "active":
            row.status = "ready"
    db.commit()
    db.refresh(target)
    return target
