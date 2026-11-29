"""
ThreatScope 3.0 — Isolated Detection Lab Router
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import get_current_user, require_analyst
from app.database import get_db
from app.models import User
from app.services.detection_lab import list_fixture_packs, run_isolated_lab_evaluation

router = APIRouter(prefix="/api/lab", tags=["detection-lab"])


class LabEvaluateRequest(BaseModel):
    pack_id: str | None = Field(default="core_defensive_suite")
    custom_records: list[dict[str, Any]] | None = Field(default=None, max_length=50)
    include_historical_sample: bool = Field(default=False)
    historical_limit: int = Field(default=8, ge=1, le=25)
    risk_threshold: int = Field(default=68, ge=10, le=95)


@router.get("/fixtures")
def get_lab_fixtures(_: User = Depends(get_current_user)):
    return {
        "isolated": True,
        "mutates_production_db": False,
        "packs": list_fixture_packs(),
    }


@router.post("/evaluate")
def evaluate_lab_suite(
    payload: LabEvaluateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_analyst),
):
    return run_isolated_lab_evaluation(
        db,
        pack_id=payload.pack_id,
        custom_records=payload.custom_records,
        include_historical_sample=payload.include_historical_sample,
        historical_limit=payload.historical_limit,
        risk_threshold=payload.risk_threshold,
    )
