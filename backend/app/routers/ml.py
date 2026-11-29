from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ..auth import get_current_user, record_audit, require_admin, require_analyst
from ..database import get_db
from ..ml.features import EXCLUDED_LEAKAGE_COLUMNS, FEATURE_NAMES
from ..ml.inference import predict_telemetry
from ..ml.monitoring import compute_model_monitoring
from ..ml.registry import (
    activate_model_version,
    get_active_supervised_model,
    get_latest_anomaly_model,
    list_model_versions,
)
from ..ml.training import train_ml_pipeline
from ..ml.validation import DatasetValidationError
from ..models import MLPredictionLog, User
from ..schemas import (
    MLFeedbackRequest,
    MLModelVersionOut,
    MLPredictRequest,
    MLPredictionOut,
    MLTrainRequest,
)

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


@router.get("/status")
def get_ml_status(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    models = list_model_versions(db)
    active_model = get_active_supervised_model(db)
    anomaly_model = get_latest_anomaly_model(db)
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
        "monitoring": monitoring,
        "recent_predictions": [MLPredictionOut.model_validate(p).model_dump() for p in recent_predictions],
    }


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

