"""
shap_explainer.py
-----------------
Wraps the trained LSTM Autoencoder with SHAP's DeepExplainer
to compute per-feature attributions for anomalous sessions.

Answers: "Which features caused this anomaly score, and by how much?"
"""

import numpy as np
import shap
from typing import List, Dict, Optional
from anomaly_detection.config import FEATURE_NAMES, NUM_FEATURES, SEQUENCE_LENGTH


class SHAPExplainer:

    def __init__(self, model, background_data: np.ndarray):
        """
        Args:
            model:           the trained Keras LSTM Autoencoder
            background_data: small sample of NORMAL sessions used as SHAP baseline
                             shape: (n_background, SEQUENCE_LENGTH, NUM_FEATURES)
                             Typically 50–100 random normal training samples.
        """
        self.model   = model
        self.explainer = None
        self._init_explainer(background_data)

    def _init_explainer(self, background_data: np.ndarray):
        try:
            # DeepSHAP works directly with Keras models
            self.explainer = shap.DeepExplainer(self.model, background_data)
            print(f"[shap] DeepExplainer initialised with {len(background_data)} background samples")
        except Exception as e:
            print(f"[shap] WARNING: Could not initialise DeepExplainer: {e}")
            print("[shap] Falling back to GradientExplainer")
            try:
                self.explainer = shap.GradientExplainer(self.model, background_data)
            except Exception as e2:
                print(f"[shap] GradientExplainer also failed: {e2}. SHAP disabled.")
                self.explainer = None

    def explain(
        self,
        session_sequence: np.ndarray,
    ) -> Optional[List[Dict]]:
        """
        Computes SHAP values for one session sequence.

        Args:
            session_sequence: shape (1, SEQUENCE_LENGTH, NUM_FEATURES) — already scaled

        Returns:
            List of dicts sorted by |contribution| descending:
            [{"feature": "is_after_hours", "value": 1.0, "contribution": 0.34}, ...]
            Returns None if SHAP is not available.
        """
        if self.explainer is None:
            return None

        try:
            shap_values = self.explainer.shap_values(session_sequence)

            # shap_values shape for LSTM: (1, T, features) — one value per timestep per feature
            # We average across the time dimension to get one importance per feature
            if isinstance(shap_values, list):
                # Multi-output case: average across outputs
                vals = np.mean([np.abs(sv) for sv in shap_values], axis=0)
            else:
                vals = np.abs(shap_values)

            # Average across time steps: shape → (features,)
            feature_importance = np.mean(vals[0], axis=0)  # shape: (NUM_FEATURES,)

            # Normalise to sum to 1 for readable "contribution" percentages
            total = np.sum(feature_importance) + 1e-8
            normalised = feature_importance / total

            # Get the actual feature values from the last timestep (most recent session)
            last_timestep_values = session_sequence[0, -1, :]  # shape: (NUM_FEATURES,)

            results = []
            for i, fname in enumerate(FEATURE_NAMES):
                results.append({
                    "feature":      fname,
                    "value":        round(float(last_timestep_values[i]), 4),
                    "contribution": round(float(normalised[i]), 4),
                })

            # Sort by contribution descending
            results.sort(key=lambda x: x["contribution"], reverse=True)
            return results

        except Exception as e:
            print(f"[shap] explain() failed: {e}")
            return None
