"""
pattern_matcher.py
------------------
Lightweight rule-based pattern overlay.
Catches high-risk patterns the LSTM might not weight heavily enough
on sparse data (e.g. first-ever USB use only happens once per user).

Returns a score between 0.0 and 1.0.
"""

from typing import Dict


def match_patterns(features: Dict[str, float]) -> float:
    """
    Evaluates a set of known high-risk patterns against the feature vector.
    Returns pattern_match_score in range [0.0, 1.0].
    """
    score = 0.0

    # Login outside working hours (2am–5am is the most suspicious window)
    if features.get("is_after_hours", 0) == 1.0:
        hour = features.get("login_hour", 12)
        if 2 <= hour <= 5:
            score += 0.4   # 2am–5am: highest suspicion
        else:
            score += 0.2   # other off-hours (early morning, late evening)

    # First-ever USB device (usb_is_new_device = 1)
    if features.get("usb_is_new_device", 0) == 1.0:
        score += 0.4

    # Bulk file deletion
    if features.get("file_delete_ratio", 0) > 0.5:
        score += 0.5

    # Extreme file access volume in one hour (potential bulk download/exfiltration)
    file_count = features.get("file_access_count", 0)
    if file_count > 500:
        score += 0.6
    elif file_count > 200:
        score += 0.3

    # Many failed logins (brute force / credential stuffing)
    success_rate = features.get("login_success_rate", 1.0)
    if success_rate < 0.3:
        score += 0.4
    elif success_rate < 0.6:
        score += 0.2

    # Non-standard port usage
    if features.get("has_unusual_port", 0) == 1.0:
        score += 0.3

    # High data transfer volume (log10 scale: >6 = >1MB, >7 = >10MB)
    bytes_log = features.get("bytes_transferred_total", 0)
    if bytes_log > 7:
        score += 0.5   # >10MB transferred in one hour
    elif bytes_log > 6:
        score += 0.25  # >1MB

    # High sensitive file ratio AND high file count (data staging)
    if features.get("sensitive_file_ratio", 0) > 0.5 and file_count > 50:
        score += 0.4

    # USB + large file access in same session (classic exfiltration combo)
    if features.get("usb_connected", 0) == 1.0 and file_count > 100:
        score += 0.4

    # Cap at 1.0
    return min(1.0, score)
