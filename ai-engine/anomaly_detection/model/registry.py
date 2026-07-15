"""
registry.py
-----------
Saves and loads trained model versions.
Each version = one .keras file + one metadata JSON file.
"""

import os
import json
from datetime import datetime
from typing import Optional, Dict, Any
import tensorflow as tf
from tensorflow import keras
from anomaly_detection.config import MODEL_DIR


def save_model(
    model: keras.Model,
    threshold: float,
    version_tag: str,
) -> str:
    """
    Saves the trained model and its metadata.

    Returns the path to the saved model file.
    """
    os.makedirs(MODEL_DIR, exist_ok=True)

    model_path = os.path.join(MODEL_DIR, f"{version_tag}.keras")
    meta_path  = os.path.join(MODEL_DIR, f"{version_tag}.json")
    latest_meta_path = os.path.join(MODEL_DIR, "latest.json")

    # Save model weights + architecture
    model.save(model_path)

    # Save metadata
    metadata = {
        "version": version_tag,
        "model_path": model_path,
        "threshold": threshold,
        "trained_at": datetime.utcnow().isoformat(),
    }
    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2)

    # Update the "latest" pointer
    with open(latest_meta_path, "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"[registry] Saved model version: {version_tag}")
    print(f"[registry] Model:    {model_path}")
    print(f"[registry] Threshold: {threshold:.6f}")
    return model_path


def load_model(version_tag: str = "latest") -> tuple:
    """
    Loads a model by version tag.
    Use version_tag='latest' to load the most recently saved model.

    Returns:
        (model, threshold, metadata_dict)
    Raises:
        FileNotFoundError if the version doesn't exist.
    """
    if version_tag == "latest":
        meta_path = os.path.join(MODEL_DIR, "latest.json")
    else:
        meta_path = os.path.join(MODEL_DIR, f"{version_tag}.json")

    if not os.path.exists(meta_path):
        raise FileNotFoundError(
            f"Model version '{version_tag}' not found in {MODEL_DIR}.\n"
            f"Run training first: python -m anomaly_detection.model.trainer"
        )

    with open(meta_path, "r") as f:
        metadata = json.load(f)

    model_path = metadata["model_path"]
    if not os.path.exists(model_path):
        raise FileNotFoundError(f"Model file not found: {model_path}")

    model = keras.models.load_model(model_path)
    threshold = float(metadata["threshold"])

    print(f"[registry] Loaded model version: {metadata['version']}")
    print(f"[registry] Threshold: {threshold:.6f}")
    return model, threshold, metadata


def list_versions() -> list:
    """
    Returns all saved model versions (sorted newest first).
    """
    if not os.path.exists(MODEL_DIR):
        return []

    versions = []
    for fname in os.listdir(MODEL_DIR):
        if fname.endswith(".json") and fname != "latest.json":
            with open(os.path.join(MODEL_DIR, fname)) as f:
                versions.append(json.load(f))

    return sorted(versions, key=lambda v: v.get("trained_at", ""), reverse=True)


def model_exists() -> bool:
    """
    Returns True if at least one trained model is saved.
    """
    latest_path = os.path.join(MODEL_DIR, "latest.json")
    return os.path.exists(latest_path)
