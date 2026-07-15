"""
trainer.py
----------
Handles:
  1. Loading + preprocessing the CERT Insider Threat Dataset r4.2
  2. Building sliding-window sequences for LSTM input
  3. Training the LSTM Autoencoder (on normal sessions only)
  4. Calibrating the anomaly threshold
  5. Saving the trained model + threshold

HOW TO RUN TRAINING:
  From the ai-engine/ directory:
    python -m anomaly_detection.model.trainer

CERT Dataset setup:
  Download from: https://resources.sei.cmu.edu/library/asset-view.cfm?assetid=508099
  Place CSV files in: anomaly_detection/data/cert_dataset/
  Required files: logon.csv, file.csv, device.csv, http.csv, insider.csv
"""

import os
import json
import numpy as np
import pandas as pd
from datetime import datetime
from typing import Tuple, Dict, Any

from anomaly_detection.config import (
    CERT_DATASET_DIR,
    MODEL_DIR,
    SEQUENCE_LENGTH,
    NUM_FEATURES,
    FEATURE_NAMES,
    THRESHOLD_K,
    SENSITIVE_EXTENSIONS,
    STANDARD_PORTS,
)
from anomaly_detection.model.lstm_autoencoder import (
    build_lstm_autoencoder,
    compile_model,
    compute_reconstruction_errors,
    compute_threshold,
)
from anomaly_detection.features.normaliser import FeatureNormaliser
from anomaly_detection.model.registry import save_model


# ----------------------------------------------------------------
# 1. LOAD CERT DATASET
# ----------------------------------------------------------------

def load_cert_data() -> Dict[str, pd.DataFrame]:
    """
    Loads the CERT r4.2 CSV files.
    Returns a dict of DataFrames: logon, file, device, insider.
    http.csv is optional (14.5GB - skipped by default, no network features in our model).
    insider.csv is looked for in answers/ subfolder first, then cert_dataset root.
    """
    data = {}

    # --- Required files: logon, file, device ---
    required_files = ["logon.csv", "file.csv", "device.csv"]
    for fname in required_files:
        fpath = os.path.join(CERT_DATASET_DIR, fname)
        if not os.path.exists(fpath):
            raise FileNotFoundError(
                f"CERT dataset file not found: {fpath}\n"
                f"Place CSV files in: {CERT_DATASET_DIR}"
            )
        key = fname.replace(".csv", "")
        data[key] = pd.read_csv(fpath)
        print(f"[trainer] Loaded {fname}: {len(data[key])} rows")

    # --- insider.csv: check answers/ subfolder first, then root ---
    insider_candidates = [
        os.path.join(CERT_DATASET_DIR, "answers", "insider.csv"),
        os.path.join(CERT_DATASET_DIR, "insider.csv"),
        os.path.join(CERT_DATASET_DIR, "answers", "insiders.csv"),
    ]
    insider_path = None
    for candidate in insider_candidates:
        if os.path.exists(candidate):
            insider_path = candidate
            break

    if insider_path:
        data["insider"] = pd.read_csv(insider_path)
        print(f"[trainer] Loaded insider labels: {len(data['insider'])} rows from {insider_path}")
    else:
        # No insider labels found — train without excluding malicious users
        # This is safe: it just means the model trains on slightly noisier data
        print("[trainer] WARNING: insider.csv not found in answers/ or cert_dataset/")
        print("[trainer] Continuing without malicious user exclusion.")
        print(f"[trainer] Checked: {insider_candidates}")
        data["insider"] = pd.DataFrame(columns=["user"])

    # --- http.csv: optional, not used in our feature set ---
    http_path = os.path.join(CERT_DATASET_DIR, "http.csv")
    if os.path.exists(http_path):
        data["http"] = pd.read_csv(http_path)
        print(f"[trainer] Loaded http.csv: {len(data['http'])} rows")
    else:
        print("[trainer] http.csv not found (optional, skipping - not used in feature set)")
        data["http"] = pd.DataFrame(columns=["user", "date", "url"])

    return data


def get_malicious_users(insider_df: pd.DataFrame) -> set:
    """
    Returns the set of userids who appear in the insider threat scenarios.
    Used to EXCLUDE them from training data (we only train on normal users).
    """
    if "user" in insider_df.columns:
        return set(insider_df["user"].unique())
    elif "User" in insider_df.columns:
        return set(insider_df["User"].unique())
    return set()


# ----------------------------------------------------------------
# 2. FEATURE EXTRACTION FROM CERT DATA
# ----------------------------------------------------------------

def extract_cert_features(
    logon_df: pd.DataFrame,
    file_df: pd.DataFrame,
    device_df: pd.DataFrame,
    http_df: pd.DataFrame,
    malicious_users: set,
) -> pd.DataFrame:
    """
    Builds a session-level feature DataFrame from CERT CSVs.
    One row = one user + one calendar hour = one session.
    Fully vectorized using pandas groupby — no Python loops over rows.
    """
    import math

    def norm_cols(df):
        df = df.copy()
        df.columns = [c.lower().strip() for c in df.columns]
        return df

    logon_df  = norm_cols(logon_df)
    file_df   = norm_cols(file_df)
    device_df = norm_cols(device_df)

    print("[trainer] Parsing timestamps...")
    for df in [logon_df, file_df, device_df]:
        col = "date" if "date" in df.columns else ("datetime" if "datetime" in df.columns else None)
        if col:
            df["date"] = pd.to_datetime(df[col], errors="coerce")

    print("[trainer] Filtering malicious users...")
    for df in [logon_df, file_df, device_df]:
        if "user" in df.columns:
            df.drop(df[df["user"].isin(malicious_users)].index, inplace=True)

    # ----------------------------------------------------------------
    # LOGON FEATURES — fully vectorized groupby
    # ----------------------------------------------------------------
    print("[trainer] Building login session features...")
    logon_df["hour_bucket"] = logon_df["date"].dt.floor("h")
    logon_df["hour"]        = logon_df["date"].dt.hour
    logon_df["dow"]         = logon_df["date"].dt.dayofweek

    has_activity = "activity" in logon_df.columns
    if has_activity:
        logon_df["is_logon"] = (logon_df["activity"].str.lower() == "logon").astype(int)
    else:
        logon_df["is_logon"] = 1

    login_agg = logon_df.groupby(["user", "hour_bucket"]).agg(
        login_count        = ("user", "count"),
        success_logins     = ("is_logon", "sum"),
        login_hour         = ("hour", "first"),
        login_day_of_week  = ("dow", "first"),
    ).reset_index()

    login_agg["login_success_rate"] = (
        login_agg["success_logins"] / login_agg["login_count"]
    ).clip(0, 1)
    login_agg["is_after_hours"] = (
        (login_agg["login_hour"] < 8) | (login_agg["login_hour"] > 20)
    ).astype(float)

    # ----------------------------------------------------------------
    # FILE FEATURES — vectorized groupby
    # ----------------------------------------------------------------
    print("[trainer] Building file access session features...")
    file_sessions = pd.DataFrame(columns=["user", "hour_bucket"])

    if "user" in file_df.columns and "date" in file_df.columns:
        file_df["hour_bucket"] = file_df["date"].dt.floor("h")

        if "activity" in file_df.columns:
            file_df["act_lower"]  = file_df["activity"].str.lower()
            file_df["is_write"]   = file_df["act_lower"].isin(["write", "open"]).astype(int)
            file_df["is_delete"]  = file_df["act_lower"].str.contains("delete", na=False).astype(int)
        else:
            file_df["is_write"]  = 0
            file_df["is_delete"] = 0

        if "filename" in file_df.columns:
            ext_set = SENSITIVE_EXTENSIONS
            file_df["is_sensitive"] = file_df["filename"].fillna("").apply(
                lambda f: 1 if any(f.lower().endswith(e) for e in ext_set) else 0
            )
            fname_col = "filename"
        else:
            file_df["is_sensitive"] = 0
            fname_col = "user"  # fallback — nunique will just count users

        file_sessions = file_df.groupby(["user", "hour_bucket"]).agg(
            file_access_count     = ("user", "count"),
            file_write_count      = ("is_write", "sum"),
            file_delete_count     = ("is_delete", "sum"),
            unique_files_accessed = (fname_col, "nunique"),
            sensitive_count       = ("is_sensitive", "sum"),
        ).reset_index()

        file_sessions["file_write_ratio"] = (
            file_sessions["file_write_count"] / file_sessions["file_access_count"]
        ).fillna(0).clip(0, 1)
        file_sessions["file_delete_ratio"] = (
            file_sessions["file_delete_count"] / file_sessions["file_access_count"]
        ).fillna(0).clip(0, 1)
        file_sessions["sensitive_file_ratio"] = (
            file_sessions["sensitive_count"] / file_sessions["file_access_count"]
        ).fillna(0).clip(0, 1)

    # ----------------------------------------------------------------
    # USB/DEVICE FEATURES — vectorized groupby
    # ----------------------------------------------------------------
    print("[trainer] Building USB session features...")
    usb_sessions = pd.DataFrame(columns=["user", "hour_bucket"])

    if "user" in device_df.columns and "date" in device_df.columns:
        device_df["hour_bucket"] = device_df["date"].dt.floor("h")
        usb_sessions = device_df.groupby(["user", "hour_bucket"]).agg(
            usb_event_count = ("user", "count"),
        ).reset_index()
        usb_sessions["usb_connected"]    = 1.0
        usb_sessions["usb_is_new_device"] = 0.0  # no history in CERT dataset

    # ----------------------------------------------------------------
    # MERGE ALL FEATURES
    # ----------------------------------------------------------------
    print("[trainer] Merging all features...")
    sessions = login_agg[["user", "hour_bucket", "login_count", "login_success_rate",
                           "login_hour", "login_day_of_week", "is_after_hours"]]

    if len(file_sessions) > 0:
        sessions = sessions.merge(
            file_sessions[["user", "hour_bucket", "file_access_count",
                           "file_write_ratio", "file_delete_ratio",
                           "unique_files_accessed", "sensitive_file_ratio"]],
            on=["user", "hour_bucket"], how="left"
        )
    else:
        for col in ["file_access_count", "file_write_ratio", "file_delete_ratio",
                    "unique_files_accessed", "sensitive_file_ratio"]:
            sessions[col] = 0.0

    if len(usb_sessions) > 0:
        sessions = sessions.merge(
            usb_sessions[["user", "hour_bucket", "usb_connected",
                          "usb_event_count", "usb_is_new_device"]],
            on=["user", "hour_bucket"], how="left"
        )
    else:
        sessions["usb_connected"]     = 0.0
        sessions["usb_event_count"]   = 0.0
        sessions["usb_is_new_device"] = 0.0

    # Fill NaN from left joins with 0
    sessions.fillna(0.0, inplace=True)

    # ----------------------------------------------------------------
    # DERIVED + CYCLICAL FEATURES
    # ----------------------------------------------------------------
    sessions["file_access_after_hours"] = (
        (sessions["file_access_count"] > 0) & (sessions["is_after_hours"] == 1.0)
    ).astype(float)

    # Network features: zero (http.csv not downloaded)
    sessions["network_connection_count"] = 0.0
    sessions["unique_destinations"]      = 0.0
    sessions["bytes_transferred_total"]  = 0.0
    sessions["has_unusual_port"]         = 0.0

    # Cyclical time encoding
    sessions["hour_sin"] = np.sin(2 * np.pi * sessions["login_hour"] / 24)
    sessions["hour_cos"] = np.cos(2 * np.pi * sessions["login_hour"] / 24)
    sessions["day_sin"]  = np.sin(2 * np.pi * sessions["login_day_of_week"] / 7)

    # Rename to match FEATURE_NAMES
    sessions.rename(columns={"hour_bucket": "hour_bucket"}, inplace=True)

    # Keep only needed columns
    keep_cols = ["user", "hour_bucket"] + FEATURE_NAMES
    for col in keep_cols:
        if col not in sessions.columns:
            sessions[col] = 0.0
    sessions = sessions[keep_cols]

    print(f"[trainer] Extracted {len(sessions)} sessions from {sessions['user'].nunique()} normal users")
    return sessions


# ----------------------------------------------------------------
# 3. BUILD SEQUENCES
# ----------------------------------------------------------------

def build_sequences(
    session_df: pd.DataFrame,
    sequence_length: int = SEQUENCE_LENGTH,
) -> np.ndarray:
    """
    Creates sliding window sequences of length T per user.
    Sequences preserve temporal order within each user.

    Returns np.ndarray of shape (n_sequences, T, NUM_FEATURES).
    """
    sequences = []

    for user, user_data in session_df.groupby("user"):
        user_data = user_data.sort_values("hour_bucket")
        feature_matrix = user_data[FEATURE_NAMES].values  # shape: (n_sessions, 21)

        # Slide a window of length T across this user's sessions
        for i in range(len(feature_matrix) - sequence_length + 1):
            seq = feature_matrix[i : i + sequence_length]
            sequences.append(seq)

    if not sequences:
        raise ValueError("No sequences built — not enough session data.")

    arr = np.array(sequences, dtype=np.float32)
    print(f"[trainer] Built {len(arr)} sequences of shape {arr.shape}")
    return arr


# ----------------------------------------------------------------
# 4. TRAIN
# ----------------------------------------------------------------

def train(
    sequences: np.ndarray,
    validation_split: float = 0.15,
    epochs: int = 50,
    batch_size: int = 32,
    k: float = THRESHOLD_K,
) -> Tuple[object, float, FeatureNormaliser]:
    """
    Trains the LSTM Autoencoder.

    Returns:
        model:       trained Keras model
        threshold:   calibrated anomaly threshold
        normaliser:  fitted scaler (save this for inference)
    """
    # Flatten to 2D for scaler fitting: (n_sequences * T, features)
    n, T, F = sequences.shape
    flat = sequences.reshape(-1, F)

    normaliser = FeatureNormaliser()
    flat_scaled = normaliser.fit_transform(flat)
    sequences_scaled = flat_scaled.reshape(n, T, F)

    # Train/validation split (temporal split within shuffled data)
    from sklearn.model_selection import train_test_split
    X_train, X_val = train_test_split(
        sequences_scaled,
        test_size=validation_split,
        random_state=42,
        shuffle=True,
    )

    print(f"[trainer] Train: {X_train.shape}  Val: {X_val.shape}")

    model = build_lstm_autoencoder(sequence_length=T, num_features=F)
    model = compile_model(model)
    model.summary()

    history = model.fit(
        X_train, X_train,           # autoencoder: input == target
        validation_data=(X_val, X_val),
        epochs=epochs,
        batch_size=batch_size,
        callbacks=[
            __import__("tensorflow").keras.callbacks.EarlyStopping(
                monitor="val_loss",
                patience=5,
                restore_best_weights=True,
            )
        ],
        verbose=1,
    )

    # Calibrate threshold on validation set
    val_errors = compute_reconstruction_errors(model, X_val)
    threshold = compute_threshold(val_errors, k=k)

    print(f"[trainer] Training complete. Final val_loss: {min(history.history['val_loss']):.6f}")
    return model, threshold, normaliser


# ----------------------------------------------------------------
# 5. MAIN — run this directly to train
# ----------------------------------------------------------------

if __name__ == "__main__":
    import math

    print("=" * 60)
    print("UBA — LSTM Autoencoder Training")
    print("=" * 60)

    # Load CERT data
    data = load_cert_data()
    malicious_users = get_malicious_users(data["insider"])
    print(f"[trainer] Malicious users in CERT dataset: {len(malicious_users)}")

    # Extract features (normal users only)
    session_df = extract_cert_features(
        logon_df  = data["logon"],
        file_df   = data["file"],
        device_df = data["device"],
        http_df   = data["http"],
        malicious_users = malicious_users,
    )

    # Build sequences
    sequences = build_sequences(session_df, sequence_length=SEQUENCE_LENGTH)

    # Train
    model, threshold, normaliser = train(sequences, epochs=50, batch_size=32)

    # Save everything
    version_tag = f"v{datetime.now().strftime('%Y%m%d_%H%M')}"
    save_model(model, threshold, version_tag)
    normaliser.save()

    print(f"\n[trainer] Model saved as version: {version_tag}")
    print(f"[trainer] Anomaly threshold: {threshold:.6f}")
    print("[trainer] Done. You can now start the FastAPI service.")
