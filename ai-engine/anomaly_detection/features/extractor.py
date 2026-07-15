"""
extractor.py
------------
Takes a session dict (from session_builder) and computes
all 21 features that the LSTM Autoencoder model expects.

Feature order MUST match config.FEATURE_NAMES exactly.
"""

import math
from typing import Dict, Any, List, Set
from pathlib import Path
from anomaly_detection.config import (
    FEATURE_NAMES,
    SENSITIVE_EXTENSIONS,
    STANDARD_PORTS,
)


def extract_features(
    session: Dict[str, Any],
    known_usb_devices: Set[str],
) -> Dict[str, float]:
    """
    Extracts all 21 features from a single session dict.

    Args:
        session:           dict with keys: window_start, window_end, events
        known_usb_devices: set of device IDs this user has connected before

    Returns:
        dict mapping each feature name → float value
    """
    events: List[Dict] = session.get("events", [])
    window_start = session["window_start"]

    # Split events by type
    login_events  = [e for e in events if e.get("eventType") == "login"]
    file_events   = [e for e in events if e.get("eventType") == "file_access"]
    usb_events    = [e for e in events if e.get("eventType") == "usb"]
    net_events    = [e for e in events if e.get("eventType") == "network"]

    # ----------------------------------------------------------------
    # LOGIN BEHAVIOUR FEATURES (5)
    # ----------------------------------------------------------------

    login_hour = window_start.hour  # 0–23

    login_day_of_week = window_start.weekday()  # 0=Mon, 6=Sun

    total_logins   = len(login_events)
    success_logins = sum(1 for e in login_events if e.get("details", {}).get("success", False))
    login_success_rate = (success_logins / total_logins) if total_logins > 0 else 1.0

    login_count = total_logins

    is_after_hours = 1.0 if (login_hour < 8 or login_hour > 20) else 0.0

    # ----------------------------------------------------------------
    # FILE ACCESS FEATURES (6)
    # ----------------------------------------------------------------

    file_access_count = len(file_events)

    write_delete_actions = {"write", "delete", "append"}
    delete_actions       = {"delete"}

    file_write_count  = sum(1 for e in file_events
                            if e.get("details", {}).get("action", "") in write_delete_actions)
    file_delete_count = sum(1 for e in file_events
                            if e.get("details", {}).get("action", "") in delete_actions)

    file_write_ratio  = (file_write_count  / file_access_count) if file_access_count > 0 else 0.0
    file_delete_ratio = (file_delete_count / file_access_count) if file_access_count > 0 else 0.0

    file_paths = [
        e.get("details", {}).get("filePath", "") for e in file_events
    ]
    unique_files_accessed = len(set(p for p in file_paths if p))

    file_access_after_hours = 1.0 if (file_access_count > 0 and is_after_hours) else 0.0

    # Count files with sensitive extensions
    sensitive_count = 0
    for path_str in file_paths:
        if not path_str:
            continue
        suffix = Path(path_str).suffix.lower()
        if suffix in SENSITIVE_EXTENSIONS:
            sensitive_count += 1
    sensitive_file_ratio = (sensitive_count / file_access_count) if file_access_count > 0 else 0.0

    # ----------------------------------------------------------------
    # USB FEATURES (3)
    # ----------------------------------------------------------------

    usb_connected  = 1.0 if len(usb_events) > 0 else 0.0
    usb_event_count = len(usb_events)

    # Check if any device in this session is new for this user
    session_device_ids = {
        e.get("details", {}).get("deviceId", "") for e in usb_events
        if e.get("details", {}).get("deviceId")
    }
    new_devices = session_device_ids - known_usb_devices
    usb_is_new_device = 1.0 if len(new_devices) > 0 else 0.0

    # ----------------------------------------------------------------
    # NETWORK FEATURES (4)
    # ----------------------------------------------------------------

    network_connection_count = len(net_events)

    destinations = {
        e.get("details", {}).get("destination", "") for e in net_events
        if e.get("details", {}).get("destination")
    }
    unique_destinations = len(destinations)

    # Sum all bytes transferred, then log10 scale to handle huge ranges
    # log10(1) = 0, log10(1MB) ≈ 6, log10(1GB) ≈ 9
    total_bytes = sum(
        float(e.get("details", {}).get("bytesTransferred", 0) or 0)
        for e in net_events
    )
    bytes_transferred_total = math.log10(total_bytes + 1)  # +1 avoids log10(0)

    # Flag if any connection used a non-standard port
    unusual_port_found = False
    for e in net_events:
        dest = e.get("details", {}).get("destination", "")
        # Try to extract port from "host:port" format
        if ":" in dest:
            try:
                port = int(dest.split(":")[-1])
                if port not in STANDARD_PORTS:
                    unusual_port_found = True
                    break
            except ValueError:
                pass
    has_unusual_port = 1.0 if unusual_port_found else 0.0

    # ----------------------------------------------------------------
    # TEMPORAL / CYCLICAL FEATURES (3)
    # ----------------------------------------------------------------

    # Cyclical encoding: makes 23:00 and 00:00 feel close to the model
    hour_sin = math.sin(2 * math.pi * login_hour / 24)
    hour_cos = math.cos(2 * math.pi * login_hour / 24)
    day_sin  = math.sin(2 * math.pi * login_day_of_week / 7)

    # ----------------------------------------------------------------
    # ASSEMBLE in the exact order defined in config.FEATURE_NAMES
    # ----------------------------------------------------------------

    features = {
        "login_hour":              float(login_hour),
        "login_day_of_week":       float(login_day_of_week),
        "login_success_rate":      float(login_success_rate),
        "login_count":             float(login_count),
        "is_after_hours":          float(is_after_hours),
        "file_access_count":       float(file_access_count),
        "file_write_ratio":        float(file_write_ratio),
        "file_delete_ratio":       float(file_delete_ratio),
        "unique_files_accessed":   float(unique_files_accessed),
        "file_access_after_hours": float(file_access_after_hours),
        "sensitive_file_ratio":    float(sensitive_file_ratio),
        "usb_connected":           float(usb_connected),
        "usb_event_count":         float(usb_event_count),
        "usb_is_new_device":       float(usb_is_new_device),
        "network_connection_count":float(network_connection_count),
        "unique_destinations":     float(unique_destinations),
        "bytes_transferred_total": float(bytes_transferred_total),
        "has_unusual_port":        float(has_unusual_port),
        "hour_sin":                float(hour_sin),
        "hour_cos":                float(hour_cos),
        "day_sin":                 float(day_sin),
    }

    # Sanity check: make sure all 21 features are present
    assert set(features.keys()) == set(FEATURE_NAMES), \
        f"Feature mismatch: {set(features.keys()) ^ set(FEATURE_NAMES)}"

    return features


def features_to_vector(features: Dict[str, float]) -> List[float]:
    """
    Converts a feature dict to an ordered list matching FEATURE_NAMES.
    This is what gets passed to numpy / the model.
    """
    return [features[name] for name in FEATURE_NAMES]
