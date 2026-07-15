"""
schemas.py
----------
Pydantic models for all request and response bodies.
FastAPI uses these for automatic validation and docs.
"""

from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime


# ---- Request schemas ----

class SessionFeatures(BaseModel):
    window_start: datetime
    features: Dict[str, float] = Field(
        description="21 feature values, keyed by feature name"
    )


class ScoreRequest(BaseModel):
    user_id: str
    department: Optional[str] = None
    sessions: List[SessionFeatures] = Field(
        description="Ordered list of sessions (oldest first). Min 1, max 50."
    )


class ExtractRequest(BaseModel):
    user_id: str
    window_start: datetime
    window_end: datetime


class RetrainRequest(BaseModel):
    confirmed_normal_sessions: List[str] = Field(
        default=[],
        description="session_ids the analyst confirmed as normal (false positives)"
    )
    confirmed_malicious_sessions: List[str] = Field(
        default=[],
        description="session_ids the analyst confirmed as true threats"
    )


# ---- Response schemas ----

class SHAPValue(BaseModel):
    feature: str
    value: float
    contribution: float


class ScoredSession(BaseModel):
    window_start: datetime
    reconstruction_error: float
    normalised_anomaly_score: float
    peer_deviation_score: float
    pattern_match_score: float
    risk_score: float
    severity: Optional[str]        # None | LOW | MEDIUM | HIGH | CRITICAL
    is_anomaly: bool
    shap_values: Optional[List[SHAPValue]]
    top_reason: Optional[str]


class ScoreResponse(BaseModel):
    user_id: str
    scored_sessions: List[ScoredSession]


class ExtractResponse(BaseModel):
    user_id: str
    window_start: datetime
    features: Dict[str, float]
    event_counts: Dict[str, int]


class ModelStatusResponse(BaseModel):
    status: str
    model_version: Optional[str]
    trained_on: Optional[str]
    threshold: Optional[float]
    model_ready: bool


class RetrainResponse(BaseModel):
    status: str
    job_id: str


class HealthResponse(BaseModel):
    status: str
    service: str
    model_ready: bool
