"""
feature_worker.py
-----------------
APScheduler job that runs every 5 minutes:
  1. Finds users with new logs since last run
  2. Extracts features for each new hourly window
  3. Scores with the LSTM Autoencoder
  4. Saves results to MongoDB (session_features collection)

Also holds the singleton SHAP explainer (initialised once after model load).
"""

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Optional

import motor.motor_asyncio
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from anomaly_detection.config import MONGO_URI, SEQUENCE_LENGTH, NUM_FEATURES
from anomaly_detection.features.session_builder import (
    get_sessions_for_user,
    get_users_with_recent_activity,
    get_known_usb_devices,
)
from anomaly_detection.features.extractor import extract_features, features_to_vector
from anomaly_detection.model.inference import score_session_sequence, is_model_ready
from anomaly_detection.scoring.risk_scorer import compute_risk_score, map_severity
from anomaly_detection.scoring.peer_group import (
    get_peer_group_features, compute_peer_deviation_score
)
from anomaly_detection.scoring.pattern_matcher import match_patterns
from anomaly_detection.explainability.reason_generator import generate_reason

# Module-level SHAP explainer singleton (expensive to initialise — do it once)
_shap_explainer = None


def get_shap_explainer():
    return _shap_explainer


def init_shap_explainer(model, background_sequences):
    """
    Initialises the SHAP explainer after the model is loaded.
    background_sequences: np.ndarray of shape (n, T, features) — normal training samples
    """
    global _shap_explainer
    from anomaly_detection.explainability.shap_explainer import SHAPExplainer
    try:
        _shap_explainer = SHAPExplainer(model, background_sequences)
    except Exception as e:
        print(f"[feature_worker] SHAP init failed: {e}. Continuing without SHAP.")
        _shap_explainer = None


def get_mongo_client():
    return motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)


async def save_session_features(
    db,
    user_id: str,
    window_start: datetime,
    features: dict,
    scoring_result: dict,
):
    """Upserts a session_feature document into MongoDB."""
    doc = {
        "userId": user_id,
        "window_start": window_start,
        "features": features,
        "risk_score": scoring_result.get("risk_score"),
        "severity": scoring_result.get("severity"),
        "is_anomaly": scoring_result.get("is_anomaly"),
        "reconstruction_error": scoring_result.get("reconstruction_error"),
        "top_reason": scoring_result.get("top_reason"),
        "shap_values": scoring_result.get("shap_values"),
        "scored_at": datetime.utcnow(),
    }
    await db["session_features"].update_one(
        {"userId": user_id, "window_start": window_start},
        {"$set": doc},
        upsert=True,
    )


async def process_user(db, user_id: str, since: datetime):
    """
    Processes all new hourly sessions for one user since `since`.
    Extracts features, scores, saves results.
    """
    try:
        known_usb = await get_known_usb_devices(user_id)
        sessions  = await get_sessions_for_user(user_id, since, datetime.utcnow())

        if not sessions:
            return

        # Build the full feature vector history for this user
        # (needed for LSTM sequence context)
        all_vectors = []
        session_map = {}

        for session in sessions:
            features = extract_features(session, known_usb)
            vector   = features_to_vector(features)
            all_vectors.append(vector)
            session_map[session["window_start"]] = {
                "features": features,
                "vector":   vector,
                "session":  session,
            }

        if not is_model_ready():
            print(f"[feature_worker] Model not ready, skipping scoring for {user_id}")
            return

        # Score the most recent session using the full sequence context
        inference = score_session_sequence(all_vectors)
        latest_session_data = list(session_map.values())[-1]
        features_dict = latest_session_data["features"]

        peer_features = await get_peer_group_features(
            user_id=user_id,
            department=None,  # department lookup can be added when user profiles exist
            window_start=list(session_map.keys())[-1],
        )
        peer_score    = compute_peer_deviation_score(features_dict, peer_features)
        pattern_score = match_patterns(features_dict)
        risk_score    = compute_risk_score(
            inference["normalised_anomaly_score"],
            peer_score,
            pattern_score,
        )
        severity    = map_severity(risk_score)
        top_reason  = generate_reason(None, features_dict)

        scoring_result = {
            "risk_score":          risk_score,
            "severity":            severity,
            "is_anomaly":          inference["is_anomaly"],
            "reconstruction_error": inference["reconstruction_error"],
            "top_reason":          top_reason,
            "shap_values":         None,
        }

        latest_window_start = list(session_map.keys())[-1]
        await save_session_features(db, user_id, latest_window_start, features_dict, scoring_result)

        if severity in ("HIGH", "CRITICAL"):
            print(f"[feature_worker] ⚠️  {severity} alert for {user_id} "
                  f"| score={risk_score} | {top_reason}")

    except Exception as e:
        print(f"[feature_worker] Error processing {user_id}: {e}")


async def run_feature_extraction_cycle():
    """Main cycle: find active users, process each one."""
    since = datetime.utcnow() - timedelta(minutes=10)  # 10 min lookback with buffer
    print(f"[feature_worker] Cycle started at {datetime.utcnow().isoformat()}")

    client = get_mongo_client()
    db = client["uba_logs"]

    try:
        user_ids = await get_users_with_recent_activity(since)
        if not user_ids:
            print("[feature_worker] No active users this cycle")
            return

        print(f"[feature_worker] Processing {len(user_ids)} active users")
        for user_id in user_ids:
            await process_user(db, user_id, since)

    finally:
        client.close()

    print(f"[feature_worker] Cycle complete")


def start_scheduler() -> AsyncIOScheduler:
    """
    Starts the APScheduler background scheduler.
    Called once at FastAPI startup.
    """
    scheduler = AsyncIOScheduler()
    scheduler.add_job(
        run_feature_extraction_cycle,
        trigger="interval",
        minutes=5,
        id="feature_extraction",
        name="Feature Extraction + Scoring",
        replace_existing=True,
    )
    scheduler.start()
    print("[feature_worker] Scheduler started. Running every 5 minutes.")
    return scheduler
