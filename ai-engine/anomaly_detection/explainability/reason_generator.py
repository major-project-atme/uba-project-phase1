"""
reason_generator.py
-------------------
Converts the top SHAP feature attributions into a plain-English
summary that appears on the SOC dashboard alert card.

No LLM needed — pure rule-based mapping from feature name + value → text.
"""

from typing import List, Dict, Optional


# Maps top feature name + value condition → human-readable explanation
REASON_RULES = [
    {
        "feature":   "is_after_hours",
        "condition": lambda v: v == 1.0,
        "text":      "Activity detected outside normal working hours",
    },
    {
        "feature":   "login_hour",
        "condition": lambda v: 2 <= v <= 5,
        "text":      "Login occurred in the suspicious 2am–5am window",
    },
    {
        "feature":   "file_access_count",
        "condition": lambda v: v > 500,
        "text":      "Extremely high file access volume ({value:.0f} files in one hour)",
    },
    {
        "feature":   "file_access_count",
        "condition": lambda v: v > 200,
        "text":      "Unusually high file access volume ({value:.0f} files in one hour)",
    },
    {
        "feature":   "usb_is_new_device",
        "condition": lambda v: v == 1.0,
        "text":      "First-ever USB device connection for this user",
    },
    {
        "feature":   "file_delete_ratio",
        "condition": lambda v: v > 0.5,
        "text":      "More than half of file operations were deletions",
    },
    {
        "feature":   "login_success_rate",
        "condition": lambda v: v < 0.4,
        "text":      "Multiple failed login attempts detected (possible brute force)",
    },
    {
        "feature":   "sensitive_file_ratio",
        "condition": lambda v: v > 0.5,
        "text":      "High proportion of sensitive file types accessed (PDF, ZIP, CSV, etc.)",
    },
    {
        "feature":   "unique_destinations",
        "condition": lambda v: v > 15,
        "text":      "Connections to unusually large number of network destinations ({value:.0f})",
    },
    {
        "feature":   "bytes_transferred_total",
        "condition": lambda v: v > 7,
        "text":      "Large volume of data transferred over the network",
    },
    {
        "feature":   "has_unusual_port",
        "condition": lambda v: v == 1.0,
        "text":      "Network connection on a non-standard port detected",
    },
    {
        "feature":   "usb_connected",
        "condition": lambda v: v == 1.0,
        "text":      "USB device connected during this session",
    },
    {
        "feature":   "login_count",
        "condition": lambda v: v > 5,
        "text":      "Unusually high number of login events ({value:.0f}) in one hour",
    },
]

FALLBACK_REASON = "Behavioural pattern deviates significantly from this user's baseline"


def generate_reason(
    shap_values: Optional[List[Dict]],
    features: Dict[str, float],
) -> str:
    """
    Generates a plain-English reason from SHAP values and feature values.

    Args:
        shap_values: list of {"feature", "value", "contribution"} dicts,
                     sorted by contribution descending. Can be None.
        features:    the full feature dict for the session.

    Returns:
        A single human-readable string explaining the top reason.
    """
    if not shap_values:
        # No SHAP available — fall back to pattern-based reason
        return _pattern_based_reason(features)

    # Try to find a matching rule for the top 3 contributing features
    for shap_entry in shap_values[:3]:
        fname = shap_entry["feature"]
        value = features.get(fname, shap_entry.get("value", 0))

        for rule in REASON_RULES:
            if rule["feature"] == fname and rule["condition"](value):
                text = rule["text"]
                # Fill in the {value} placeholder if present
                if "{value" in text:
                    text = text.format(value=value)
                return text

    return FALLBACK_REASON


def _pattern_based_reason(features: Dict[str, float]) -> str:
    """
    Fallback reason generator when SHAP is unavailable.
    Checks known high-risk conditions directly on the feature dict.
    """
    if features.get("is_after_hours", 0) == 1.0:
        return "Activity detected outside normal working hours"
    if features.get("usb_is_new_device", 0) == 1.0:
        return "First-ever USB device connection for this user"
    if features.get("file_access_count", 0) > 200:
        return f"Unusually high file access volume ({features['file_access_count']:.0f} files in one hour)"
    if features.get("file_delete_ratio", 0) > 0.5:
        return "More than half of file operations were deletions"
    if features.get("login_success_rate", 1) < 0.4:
        return "Multiple failed login attempts detected"
    return FALLBACK_REASON
