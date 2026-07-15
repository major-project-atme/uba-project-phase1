"""
risk_scorer.py
--------------
Computes the final composite risk score (0–100) from:
  - normalised_anomaly_score  (60% weight): from LSTM reconstruction error
  - peer_deviation_score       (25% weight): how different from peer group
  - pattern_match_score        (15% weight): rule-based high-risk patterns

Maps the score to a severity level: LOW / MEDIUM / HIGH / CRITICAL / None
"""

from typing import Optional
from anomaly_detection.config import SEVERITY_THRESHOLDS


def compute_risk_score(
    normalised_anomaly_score: float,
    peer_deviation_score: float,
    pattern_match_score: float,
) -> float:
    """
    Computes the composite risk score.

    All three inputs must be in range [0.0, 1.0].
    Output is in range [0, 100].
    """
    raw = (
        0.60 * normalised_anomaly_score
      + 0.25 * peer_deviation_score
      + 0.15 * pattern_match_score
    )
    return round(min(100.0, raw * 100), 2)


def map_severity(risk_score: float) -> Optional[str]:
    """
    Maps a risk score to a severity label.

    Returns None if score is below LOW threshold (no alert needed).
    """
    if risk_score >= SEVERITY_THRESHOLDS["CRITICAL"]:
        return "CRITICAL"
    elif risk_score >= SEVERITY_THRESHOLDS["HIGH"]:
        return "HIGH"
    elif risk_score >= SEVERITY_THRESHOLDS["MEDIUM"]:
        return "MEDIUM"
    elif risk_score >= SEVERITY_THRESHOLDS["LOW"]:
        return "LOW"
    return None
