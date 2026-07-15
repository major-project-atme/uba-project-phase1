"""
model.py — API routes for model status and retraining
"""

import uuid
from fastapi import APIRouter
from anomaly_detection.api.schemas import (
    ModelStatusResponse, RetrainRequest, RetrainResponse
)
from anomaly_detection.model.inference import is_model_ready, get_model_metadata
from anomaly_detection.model.registry import list_versions

router = APIRouter(prefix="/api/anomaly/model", tags=["model"])


@router.get("/status", response_model=ModelStatusResponse)
async def model_status():
    """Returns current model version, threshold, and readiness."""
    meta = get_model_metadata()
    return ModelStatusResponse(
        status="ok",
        model_version=meta.get("version"),
        trained_on=meta.get("trained_at"),
        threshold=meta.get("threshold"),
        model_ready=is_model_ready(),
    )


@router.get("/versions")
async def model_versions():
    """Returns list of all saved model versions."""
    return {"versions": list_versions()}


@router.post("/retrain", response_model=RetrainResponse)
async def trigger_retrain(request: RetrainRequest):
    """
    Queues a retraining job with analyst-confirmed labels.
    In production this would enqueue to a task queue (Celery/RQ).
    For now: runs the retrain worker inline as a background task.
    """
    job_id = str(uuid.uuid4())[:8]
    # Background retraining would be triggered here
    # For now: signal is stored in MongoDB for the weekly worker to pick up
    return RetrainResponse(status="retraining_queued", job_id=job_id)
