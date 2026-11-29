from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ..auth import get_current_user, record_audit, require_admin, require_analyst
from ..database import SessionLocal, get_db
from ..ml.datasets import analyze_and_register_dataset
from ..ml.features import EXCLUDED_LEAKAGE_COLUMNS, FEATURE_NAMES
from ..ml.inference import predict_telemetry
from ..ml.monitoring import compute_model_monitoring
from ..ml.registry import (
    activate_model_version,
    get_active_supervised_model,
    get_latest_anomaly_model,
    list_model_versions,
)
from ..ml.training import TrainingCancelledError, train_ml_pipeline
from ..ml.validation import DatasetValidationError
from ..models import DatasetVersion, MLPredictionLog, MLTrainingJob, User
from ..schemas import (
    DatasetVersionOut,
    MLFeedbackRequest,
    MLModelVersionOut,
    MLPredictRequest,
    MLPredictionOut,
    MLTrainingJobOut,
    MLTrainRequest,
)

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


def _run_background_training_job(job_uid: str, payload: MLTrainRequest, actor_email: str) -> None:
    with SessionLocal() as job_db:
        job = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
        if not job or job.cancel_requested or job.status == "cancelled":
            return

        def progress_hook(status: str, pct: int, msg: str, ds_ver: str) -> None:
            row = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
            if not row:
                return
            row.status = status
            row.progress_pct = pct
            row.stage_message = msg[:250]
            if ds_ver:
                row.dataset_version = ds_ver
            row.updated_at = datetime.now(timezone.utc)
            job_db.commit()

        def is_cancelled() -> bool:
            row = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
            return bool(row and row.cancel_requested)

        try:
            trained = train_ml_pipeline(
                job_db,
                created_by=actor_email,
                test_ratio=payload.test_ratio,
                random_state=payload.random_state,
                contamination=payload.contamination,
                min_samples=payload.min_samples,
                progress_hook=progress_hook,
                is_cancelled=is_cancelled,
            )
            row = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
            if row:
                row.status = "completed"
                row.progress_pct = 100
                row.stage_message = f"Completed training {len(trained)} versioned models."
                row.trained_model_ids = [m.id for m in trained]
                row.completed_at = datetime.now(timezone.utc)
                row.updated_at = datetime.now(timezone.utc)
                job_db.commit()
        except TrainingCancelledError as exc:
            row = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
            if row:
                row.status = "cancelled"
                row.stage_message = str(exc)
                row.completed_at = datetime.now(timezone.utc)
                row.updated_at = datetime.now(timezone.utc)
                job_db.commit()
        except Exception as exc:
            row = job_db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
            if row:
                row.status = "failed"
                row.error_message = str(exc)
                row.stage_message = "Training job failed"
                row.completed_at = datetime.now(timezone.utc)
                row.updated_at = datetime.now(timezone.utc)
                job_db.commit()


@router.get("/status")
def get_ml_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    models = list_model_versions(db)
    active_model = get_active_supervised_model(db)
    anomaly_model = get_latest_anomaly_model(db)
    latest_dataset = (
        db.query(DatasetVersion)
        .order_by(DatasetVersion.created_at.desc(), DatasetVersion.id.desc())
        .first()
    )
    jobs = (
        db.query(MLTrainingJob)
        .order_by(MLTrainingJob.created_at.desc(), MLTrainingJob.id.desc())
        .limit(10)
        .all()
    )
    recent_predictions = (
        db.query(MLPredictionLog)
        .order_by(MLPredictionLog.created_at.desc(), MLPredictionLog.id.desc())
        .limit(25)
        .all()
    )
    monitoring = compute_model_monitoring(db)

    return {
        "status": "ready" if models else "untrained",
        "feature_schema": FEATURE_NAMES,
        "excluded_leakage_columns": EXCLUDED_LEAKAGE_COLUMNS,
        "models": [MLModelVersionOut.model_validate(m).model_dump() for m in models],
        "active_model": MLModelVersionOut.model_validate(active_model).model_dump() if active_model else None,
        "anomaly_model": MLModelVersionOut.model_validate(anomaly_model).model_dump() if anomaly_model else None,
        "latest_dataset": DatasetVersionOut.model_validate(latest_dataset).model_dump() if latest_dataset else None,
        "jobs": [MLTrainingJobOut.model_validate(j).model_dump() for j in jobs],
        "monitoring": monitoring,
        "recent_predictions": [MLPredictionOut.model_validate(p).model_dump() for p in recent_predictions],
    }


@router.get("/datasets", response_model=list[DatasetVersionOut])
def list_dataset_versions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(DatasetVersion)
        .order_by(DatasetVersion.created_at.desc(), DatasetVersion.id.desc())
        .limit(20)
        .all()
    )


@router.post("/datasets/check", response_model=DatasetVersionOut)
def check_and_register_dataset(
    request: Request,
    min_samples: int = Query(default=12, ge=8, le=1000),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    ds_row, _, _, _, _ = analyze_and_register_dataset(
        db,
        created_by=current_user.email,
        provenance="telemetry_history",
        min_samples=min_samples,
        deduplicate=True,
        persist=True,
    )
    assert ds_row is not None
    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_DATASET_CHECK",
        resource_type="dataset_version",
        resource_id=ds_row.version_tag,
        details=f"Registered dataset {ds_row.version_tag} (rows={ds_row.row_count}, dupes={ds_row.duplicate_count}, status={ds_row.readiness_status}).",
        request=request,
    )
    return ds_row


@router.post("/train")
def train_models(
    payload: MLTrainRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    try:
        trained = train_ml_pipeline(
            db,
            created_by=current_user.email,
            test_ratio=payload.test_ratio,
            random_state=payload.random_state,
            contamination=payload.contamination,
            min_samples=payload.min_samples,
        )
    except DatasetValidationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    active = next((m for m in trained if m.is_active), None)
    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_MODEL_TRAINING",
        resource_type="ml_model_version",
        resource_id=str(active.id if active else ""),
        details=f"Trained {len(trained)} models; active={active.version_tag if active else 'none'}",
        request=request,
    )
    return {
        "status": "trained",
        "trained_models": [MLModelVersionOut.model_validate(m).model_dump() for m in trained],
        "active_model": MLModelVersionOut.model_validate(active).model_dump() if active else None,
    }


@router.post("/train-async", response_model=MLTrainingJobOut, status_code=202)
def enqueue_training_job(
    payload: MLTrainRequest,
    background_tasks: BackgroundTasks,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    job_uid = f"mljob_{uuid.uuid4().hex[:10]}"
    job = MLTrainingJob(
        job_uid=job_uid,
        status="queued",
        progress_pct=5,
        stage_message="Queued background ML training job",
        created_by=current_user.email,
    )
    db.add(job)
    db.commit()
    db.refresh(job)

    background_tasks.add_task(_run_background_training_job, job_uid, payload, current_user.email)
    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_TRAINING_JOB_QUEUED",
        resource_type="ml_training_job",
        resource_id=job_uid,
        details="Queued asynchronous ML pipeline training job.",
        request=request,
    )
    return job


@router.get("/jobs", response_model=list[MLTrainingJobOut])
def list_training_jobs(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return (
        db.query(MLTrainingJob)
        .order_by(MLTrainingJob.created_at.desc(), MLTrainingJob.id.desc())
        .limit(20)
        .all()
    )


@router.get("/jobs/{job_uid}", response_model=MLTrainingJobOut)
def get_training_job(
    job_uid: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    job = db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
    if not job:
        raise HTTPException(status_code=404, detail="ML training job not found.")
    return job


@router.post("/jobs/{job_uid}/cancel", response_model=MLTrainingJobOut)
def cancel_training_job(
    job_uid: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    job = db.query(MLTrainingJob).filter(MLTrainingJob.job_uid == job_uid).first()
    if not job:
        raise HTTPException(status_code=404, detail="ML training job not found.")
    if job.status in ("completed", "failed", "cancelled"):
        raise HTTPException(status_code=400, detail=f"Job is already '{job.status}'.")

    job.cancel_requested = True
    if job.status == "queued":
        job.status = "cancelled"
        job.stage_message = "Cancelled before execution"
        job.completed_at = datetime.now(timezone.utc)
    else:
        job.stage_message = "Cancellation requested"
    job.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)

    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_TRAINING_JOB_CANCELLED",
        resource_type="ml_training_job",
        resource_id=job_uid,
        details=f"Requested cancellation for ML job {job_uid}.",
        request=request,
    )
    return job


@router.post("/models/{version_id}/activate", response_model=MLModelVersionOut)
def activate_model(
    version_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    try:
        activated = activate_model_version(db, version_id)
    except ValueError as exc:
        msg = str(exc)
        code = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=code, detail=msg) from exc

    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_MODEL_ACTIVATION",
        resource_type="ml_model_version",
        resource_id=str(activated.id),
        details=f"Activated ML model {activated.version_tag} ({activated.model_name})",
        request=request,
    )
    return activated


@router.post("/predict", response_model=MLPredictionOut)
def predict_from_telemetry(
    payload: MLPredictRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return predict_telemetry(db, payload)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        msg = str(exc)
        code = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=code, detail=msg) from exc


@router.post("/predict/event/{event_id}", response_model=MLPredictionOut)
def predict_existing_event(
    event_id: int,
    model_version_id: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    req = MLPredictRequest(event_id=event_id, model_version_id=model_version_id)
    try:
        return predict_telemetry(db, req)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        msg = str(exc)
        code = 404 if "not found" in msg.lower() else 400
        raise HTTPException(status_code=code, detail=msg) from exc


@router.post("/predictions/{pred_id}/feedback", response_model=MLPredictionOut)
def submit_prediction_feedback(
    pred_id: int,
    payload: MLFeedbackRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_analyst),
):
    pred = db.query(MLPredictionLog).filter(MLPredictionLog.id == pred_id).first()
    if not pred:
        raise HTTPException(status_code=404, detail="ML prediction record not found")

    pred.analyst_feedback = payload.feedback
    pred.feedback_by = current_user.email
    pred.feedback_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(pred)

    record_audit(
        db,
        actor_email=current_user.email,
        actor_role=current_user.role,
        action="ML_PREDICTION_FEEDBACK",
        resource_type="ml_prediction_log",
        resource_id=str(pred.id),
        details=f"Recorded ML prediction feedback={payload.feedback} for model={pred.model_name}",
        request=request,
    )
    return pred
