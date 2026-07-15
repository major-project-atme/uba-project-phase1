"""
inference.py
------------
Loads the trained model and scores new sessions.
Used by the FastAPI endpoint and the feature worker.
"""

import numpy as np
from typing import List, Dict, Any

from anomaly_detection.model.lstm_autoencoder import compute_reconstruction_errors
from anomaly_detection.model.registry import load_model, model_exists
from anomaly_detection.features.normaliser import get_normaliser
from anomaly_detection.config import SEQUENCE_LENGTH, NUM_FEATURES, FEATURE_NAMES


# Module-level cache: model loaded once, reused for all requests
_model = None
_threshold = None
_metadata = None


def load_model_into_memory():
    """
    Loads the latest trained model into memory.
    Called once at service startup.
    """
    global _model, _threshold, _metadata

    if not model_exists():
        print("[inference] WARNING: No trained model found. Train the model first.")
        return False

    _model, _threshold, _metadata = load_model("latest")

    normaliser = get_normaliser()
    if not normaliser.load():
        print("[inference] WARNING: No scaler found. Train the model first.")
        return False

    print(f"[inference] Model ready. Threshold: {_threshold:.6f}")
    return True


def is_model_ready() -> bool:
    return _model is not None and _threshold is not None


def score_session_sequence(
    feature_vectors: List[List[float]],
) -> Dict[str, Any]:
    """
    Scores a single sequence of sessions.

    Args:
        feature_vectors: list of T feature vectors (each of length NUM_FEATURES).
                         Must have at least SEQUENCE_LENGTH entries.
                         If more, uses the most recent SEQUENCE_LENGTH.

    Returns dict with:
        reconstruction_error: float
        normalised_anomaly_score: float (0.0–1.0)
        is_anomaly: bool
        threshold: float
    """
    if not is_model_ready():
        raise RuntimeError("Model not loaded. Call load_model_into_memory() first.")

    normaliser = get_normaliser()

    # Use the last SEQUENCE_LENGTH sessions
    vectors = feature_vectors[-SEQUENCE_LENGTH:]

    # Pad with zeros if fewer than SEQUENCE_LENGTH sessions
    while len(vectors) < SEQUENCE_LENGTH:
        vectors.insert(0, [0.0] * NUM_FEATURES)

    arr = np.array([vectors], dtype=np.float32)  # shape: (1, T, 21)

    # Scale using the same scaler used during training
    n, T, F = arr.shape
    flat = arr.reshape(-1, F)
    flat_scaled = normaliser.transform(flat)
    arr_scaled = flat_scaled.reshape(n, T, F)

    errors = compute_reconstruction_errors(_model, arr_scaled)
    reconstruction_error = float(errors[0])

    # Normalise to 0–1 based on threshold
    # Error at threshold = ~0.75 (leaves headroom to 1.0 for extreme anomalies)
    normalised = min(1.0, reconstruction_error / (_threshold * 1.33)) if _threshold > 0 else 0.0

    return {
        "reconstruction_error": reconstruction_error,
        "normalised_anomaly_score": normalised,
        "is_anomaly": reconstruction_error > _threshold,
        "threshold": _threshold,
    }


def get_model_metadata() -> Dict[str, Any]:
    return _metadata or {}
