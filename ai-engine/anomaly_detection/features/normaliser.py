"""
normaliser.py
-------------
Fits a MinMaxScaler on training data and applies it to
feature vectors before they enter the model.

The fitted scaler is saved to disk so inference uses
exactly the same scaling as training.
"""

import os
import joblib
import numpy as np
from typing import List
from anomaly_detection.config import SCALER_DIR, NUM_FEATURES


SCALER_PATH = os.path.join(SCALER_DIR, "minmax_scaler.pkl")


class FeatureNormaliser:

    def __init__(self):
        self.scaler = None

    def fit(self, feature_matrix: np.ndarray) -> None:
        """
        Fits the scaler on a 2D array of shape (n_sessions, NUM_FEATURES).
        Call this once during training, then save.
        """
        from sklearn.preprocessing import MinMaxScaler
        self.scaler = MinMaxScaler(feature_range=(0, 1))
        self.scaler.fit(feature_matrix)

    def transform(self, feature_matrix: np.ndarray) -> np.ndarray:
        """
        Scales a feature matrix using the fitted scaler.
        feature_matrix shape: (n_sessions, NUM_FEATURES)
        Returns same shape, values in [0, 1].
        """
        if self.scaler is None:
            raise RuntimeError("Scaler not fitted. Call fit() or load() first.")
        return self.scaler.transform(feature_matrix)

    def fit_transform(self, feature_matrix: np.ndarray) -> np.ndarray:
        self.fit(feature_matrix)
        return self.transform(feature_matrix)

    def save(self) -> None:
        os.makedirs(SCALER_DIR, exist_ok=True)
        joblib.dump(self.scaler, SCALER_PATH)
        print(f"[normaliser] Scaler saved to {SCALER_PATH}")

    def load(self) -> bool:
        """
        Loads scaler from disk. Returns True if successful, False if not found.
        """
        if not os.path.exists(SCALER_PATH):
            return False
        self.scaler = joblib.load(SCALER_PATH)
        print(f"[normaliser] Scaler loaded from {SCALER_PATH}")
        return True

    def is_fitted(self) -> bool:
        return self.scaler is not None


# Singleton instance used by inference
_normaliser = FeatureNormaliser()


def get_normaliser() -> FeatureNormaliser:
    return _normaliser
