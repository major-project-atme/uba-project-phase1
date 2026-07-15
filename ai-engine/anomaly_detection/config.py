import os
from dotenv import load_dotenv

load_dotenv()

MONGO_URI        = os.getenv("MONGO_URI", "mongodb://localhost:27017/uba_logs")
MODEL_DIR        = os.getenv("MODEL_DIR", "anomaly_detection/data/models")
SCALER_DIR       = os.getenv("SCALER_DIR", "anomaly_detection/data/scalers")
CERT_DATASET_DIR = os.getenv("CERT_DATASET_DIR", "anomaly_detection/data/cert_dataset")
THRESHOLD_K      = float(os.getenv("THRESHOLD_K", "3"))
PEER_GROUP_MIN   = int(os.getenv("PEER_GROUP_MIN_SIZE", "3"))
SEQUENCE_LENGTH  = int(os.getenv("SEQUENCE_LENGTH", "10"))
PORT             = int(os.getenv("PORT", "5001"))

# Feature names in fixed order — must match exactly across all files
FEATURE_NAMES = [
    "login_hour",
    "login_day_of_week",
    "login_success_rate",
    "login_count",
    "is_after_hours",
    "file_access_count",
    "file_write_ratio",
    "file_delete_ratio",
    "unique_files_accessed",
    "file_access_after_hours",
    "sensitive_file_ratio",
    "usb_connected",
    "usb_event_count",
    "usb_is_new_device",
    "network_connection_count",
    "unique_destinations",
    "bytes_transferred_total",
    "has_unusual_port",
    "hour_sin",
    "hour_cos",
    "day_sin",
]

NUM_FEATURES = len(FEATURE_NAMES)  # 21

# File extensions considered sensitive for sensitive_file_ratio
SENSITIVE_EXTENSIONS = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".zip",
    ".rar", ".key", ".pem", ".csv", ".json",
    ".sql", ".db", ".bak", ".tar", ".gz",
}

# Ports considered standard (not flagged by has_unusual_port)
STANDARD_PORTS = {80, 443, 22, 25, 53, 3306, 5432, 27017, 6379, 8080, 8443}

# Severity thresholds
SEVERITY_THRESHOLDS = {
    "CRITICAL": 86,
    "HIGH":     71,
    "MEDIUM":   51,
    "LOW":      31,
}
