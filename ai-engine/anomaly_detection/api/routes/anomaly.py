"""
anomaly.py — API routes for scoring and feature extraction
"""

from fastapi import APIRouter, HTTPException
from datetime import timezone

from anomaly_detection.api.schemas import (
    ScoreRequest, ScoreResponse, ScoredSession,
    ExtractRequest, ExtractResponse, SHAPValue,
)
from anomaly_detection.model.inference import score_session_sequence, is_model_ready
from anomaly_detection.scoring.risk_scorer import compute_risk_score, map_severity
from anomaly_detection.scoring.peer_group import (
    get_peer_group_features, compute_peer_deviation_score
)
from anomaly_detection.scoring.pattern_matcher import match_patterns
from anomaly_detection.explainability.reason_generator import generate_reason
from anomaly_detection.features.session_builder import (
    get_sessions_for_user, get_known_usb_devices
)
from anomaly_detection.features.extractor import extract_features, features_to_vector
from anomaly_detection.config import FEATURE_NAMES

router = APIRouter(prefix="/api/anomaly", tags=["anomaly"])


@router.post("/score", response_model=ScoreResponse)
async def score_sessions(request: ScoreRequest):
    """
    Score a user's sessions and return risk scores + SHAP explanations.
    This is the main endpoint called by the dashboard/alert pipeline.
    """
    if not is_model_ready():
        raise HTTPException(
            status_code=503,
            detail="Model not loaded. Train the model first: python -m anomaly_detection.model.trainer"
        )

    if not request.sessions:
        raise HTTPException(status_code=400, detail="No sessions provided")

    # Build ordered feature vector list (oldest → newest)
    all_feature_vectors = [
        features_to_vector(s.features) for s in request.sessions
    ]

    scored_sessions = []

    # Score the full sequence (uses last SEQUENCE_LENGTH sessions)
    inference_result = score_session_sequence(all_feature_vectors)

    # For each session, compute the full composite score
    # (We score the sequence once and apply the result to the most recent session)
    latest_session = request.sessions[-1]
    features_dict  = latest_session.features

    # Peer group comparison
    peer_features = await get_peer_group_features(
        user_id=request.user_id,
        department=request.department,
        window_start=latest_session.window_start,
    )
    peer_score = compute_peer_deviation_score(features_dict, peer_features)

    # Pattern match overlay
    pattern_score = match_patterns(features_dict)

    # Composite risk score
    risk_score = compute_risk_score(
        normalised_anomaly_score=inference_result["normalised_anomaly_score"],
        peer_deviation_score=peer_score,
        pattern_match_score=pattern_score,
    )
    severity = map_severity(risk_score)

    # SHAP explanation (only compute for anomalous sessions — it's expensive)
    shap_values_out = None
    top_reason = None
    if inference_result["is_anomaly"] and severity in ("MEDIUM", "HIGH", "CRITICAL"):
        from anomaly_detection.explainability.shap_explainer import SHAPExplainer
        from anomaly_detection.workers.feature_worker import get_shap_explainer
        explainer = get_shap_explainer()
        if explainer:
            import numpy as np
            from anomaly_detection.features.normaliser import get_normaliser
            from anomaly_detection.config import SEQUENCE_LENGTH, NUM_FEATURES

            normaliser = get_normaliser()
            vectors = all_feature_vectors[-SEQUENCE_LENGTH:]
            while len(vectors) < SEQUENCE_LENGTH:
                vectors.insert(0, [0.0] * NUM_FEATURES)
            arr = np.array([vectors], dtype=np.float32)
            flat = arr.reshape(-1, NUM_FEATURES)
            arr_scaled = normaliser.transform(flat).reshape(1, SEQUENCE_LENGTH, NUM_FEATURES)

            raw_shap = explainer.explain(arr_scaled)
            if raw_shap:
                shap_values_out = [SHAPValue(**s) for s in raw_shap]
                top_reason = generate_reason(raw_shap, features_dict)
        else:
            top_reason = generate_reason(None, features_dict)

    scored_sessions.append(ScoredSession(
        window_start=latest_session.window_start,
        reconstruction_error=inference_result["reconstruction_error"],
        normalised_anomaly_score=inference_result["normalised_anomaly_score"],
        peer_deviation_score=peer_score,
        pattern_match_score=pattern_score,
        risk_score=risk_score,
        severity=severity,
        is_anomaly=inference_result["is_anomaly"],
        shap_values=shap_values_out,
        top_reason=top_reason,
    ))

    return ScoreResponse(user_id=request.user_id, scored_sessions=scored_sessions)


@router.post("/features/extract", response_model=ExtractResponse)
async def extract_features_endpoint(request: ExtractRequest):
    """
    Extracts features from raw MongoDB logs for a user and time window.
    Useful for testing the feature pipeline before scoring.
    """
    known_usb = await get_known_usb_devices(request.user_id)
    sessions  = await get_sessions_for_user(
        request.user_id, request.window_start, request.window_end
    )

    if not sessions:
        raise HTTPException(
            status_code=404,
            detail=f"No logs found for user {request.user_id} in the given window"
        )

    # Use the first session in the window
    session = sessions[0]
    features = extract_features(session, known_usb)

    event_counts = {
        "login":       len([e for e in session["events"] if e.get("eventType") == "login"]),
        "file_access": len([e for e in session["events"] if e.get("eventType") == "file_access"]),
        "usb":         len([e for e in session["events"] if e.get("eventType") == "usb"]),
        "network":     len([e for e in session["events"] if e.get("eventType") == "network"]),
    }

    return ExtractResponse(
        user_id=request.user_id,
        window_start=request.window_start,
        features=features,
        event_counts=event_counts,
    )
