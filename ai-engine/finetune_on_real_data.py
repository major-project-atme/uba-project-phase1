"""
finetune_on_real_data.py
------------------------
Fine-tunes the LSTM Autoencoder on YOUR real activity logs from MongoDB.

What this does:
  1. Reads your real logs from MongoDB (login, file, USB, network events)
  2. Builds hourly session feature vectors — same 21 features as training
  3. Analyses your behaviour patterns and prints a summary
  4. Fine-tunes the existing CERT-trained model on your real normal behaviour
  5. Saves a new model version that knows YOUR specific patterns

Why this matters:
  The CERT-trained model knows "general" normal behaviour.
  After fine-tuning on your data, it knows YOUR login times,
  YOUR file access frequency, YOUR working hours — making it
  much more accurate for detecting anomalies in your specific context.

HOW TO RUN:
  cd ai-engine
  venv311\\Scripts\\activate
  python finetune_on_real_data.py

REQUIREMENTS:
  - MongoDB must be running (docker compose up)
  - At least 3 days of real logs collected (more = better model)
  - The CERT-trained model must exist in data/models/
"""

import os
import sys
import json
import math
import asyncio
from datetime import datetime, timedelta
from collections import defaultdict

import numpy as np
import pandas as pd
from dotenv import load_dotenv

load_dotenv()

# Add the ai-engine directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from anomaly_detection.config import (
    MONGO_URI, MODEL_DIR, SCALER_DIR,
    FEATURE_NAMES, NUM_FEATURES, SEQUENCE_LENGTH, THRESHOLD_K
)
from anomaly_detection.model.registry import load_model, save_model, model_exists
from anomaly_detection.model.lstm_autoencoder import (
    compile_model, compute_reconstruction_errors, compute_threshold
)
from anomaly_detection.features.normaliser import FeatureNormaliser


# ================================================================
# STEP 1 — FETCH YOUR REAL LOGS FROM MONGODB
# ================================================================

async def fetch_real_logs(days_back: int = 30):
    """
    Fetches all activity logs from MongoDB for the last N days.
    Returns a list of raw log documents.
    """
    import motor.motor_asyncio
    client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)
    db     = client["uba_logs"]

    since = datetime.utcnow() - timedelta(days=days_back)

    cursor = db["activitylogs"].find(
        {"eventTimestamp": {"$gte": since}}
    ).sort("eventTimestamp", 1)

    logs = await cursor.to_list(length=100000)
    client.close()
    print(f"[finetune] Fetched {len(logs)} real logs from last {days_back} days")
    return logs


# ================================================================
# STEP 2 — BUILD SESSION FEATURES FROM REAL LOGS
# ================================================================

def build_session_features_from_logs(logs: list) -> pd.DataFrame:
    """
    Groups real logs into 1-hour session windows and extracts
    the same 21 features used during CERT training.
    """
    if not logs:
        raise ValueError("No logs found in MongoDB. Make sure logs are being collected.")

    # Group by userId + hour bucket
    sessions = defaultdict(lambda: {
        "login": [], "file_access": [], "usb": [], "network": []
    })

    for log in logs:
        ts = log.get("eventTimestamp")
        if not ts:
            continue
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))

        user_id    = log.get("userId", "unknown")
        event_type = log.get("eventType", "")
        hour_key   = ts.strftime(f"{user_id}|%Y-%m-%d-%H")

        if event_type in sessions[hour_key]:
            sessions[hour_key][event_type].append(log)
        sessions[hour_key]["_meta"] = {
            "userId":    user_id,
            "hour_start": ts.replace(minute=0, second=0, microsecond=0),
        }

    print(f"[finetune] Found {len(sessions)} hourly session windows")

    # Extract features per session
    SENSITIVE_EXTS = {
        ".pdf", ".docx", ".xlsx", ".zip", ".csv",
        ".pptx", ".key", ".pem", ".sql", ".db", ".json"
    }
    STANDARD_PORTS = {80, 443, 22, 25, 53, 3306, 5432}

    rows = []
    for session_key, data in sessions.items():
        meta = data.get("_meta", {})
        if not meta:
            continue

        user_id    = meta["userId"]
        hour_start = meta["hour_start"]
        hour       = hour_start.hour
        dow        = hour_start.weekday()

        login_events  = data.get("login",       [])
        file_events   = data.get("file_access", [])
        usb_events    = data.get("usb",         [])
        net_events    = data.get("network",     [])

        # Login features
        login_count        = len(login_events)
        success_logins     = sum(1 for e in login_events if e.get("details", {}).get("success", False))
        login_success_rate = success_logins / login_count if login_count > 0 else 1.0
        is_after_hours     = 1.0 if (hour < 8 or hour > 20) else 0.0

        # File features
        file_count     = len(file_events)
        write_actions  = {"write", "append", "create", "read+write", "write+read"}
        delete_actions = {"delete"}
        write_count    = sum(1 for e in file_events
                            if any(a in e.get("details", {}).get("action", "")
                                   for a in ["write", "append", "create"]))
        delete_count   = sum(1 for e in file_events
                            if "delete" in e.get("details", {}).get("action", ""))
        file_write_ratio  = write_count  / file_count if file_count > 0 else 0.0
        file_delete_ratio = delete_count / file_count if file_count > 0 else 0.0

        file_paths    = [e.get("details", {}).get("filePath", "") for e in file_events]
        unique_files  = len(set(p for p in file_paths if p))
        sensitive_count = sum(
            1 for p in file_paths
            if any(p.lower().endswith(ext) for ext in SENSITIVE_EXTS)
        )
        sensitive_ratio    = sensitive_count / file_count if file_count > 0 else 0.0
        file_after_hours   = 1.0 if (file_count > 0 and is_after_hours) else 0.0

        # USB features
        usb_count     = len(usb_events)
        usb_connected = 1.0 if usb_count > 0 else 0.0
        usb_is_new    = 1.0 if any(
            e.get("details", {}).get("isUnusualPort") or
            e.get("details", {}).get("action") == "connected"
            for e in usb_events
        ) else 0.0

        # Network features
        net_count  = len(net_events)
        dests      = set(e.get("details", {}).get("destination", "") for e in net_events)
        total_bytes = sum(float(e.get("details", {}).get("bytesTransferred", 0) or 0)
                         for e in net_events)
        bytes_log  = math.log10(total_bytes + 1)
        unusual_port = 1.0 if any(
            e.get("details", {}).get("isUnusualPort", False) for e in net_events
        ) else 0.0

        # Cyclical time encoding
        hour_sin = math.sin(2 * math.pi * hour / 24)
        hour_cos = math.cos(2 * math.pi * hour / 24)
        day_sin  = math.sin(2 * math.pi * dow  / 7)

        rows.append({
            "userId":                   user_id,
            "hour_start":               hour_start,
            "login_hour":               float(hour),
            "login_day_of_week":        float(dow),
            "login_success_rate":       float(login_success_rate),
            "login_count":              float(login_count),
            "is_after_hours":           float(is_after_hours),
            "file_access_count":        float(file_count),
            "file_write_ratio":         float(file_write_ratio),
            "file_delete_ratio":        float(file_delete_ratio),
            "unique_files_accessed":    float(unique_files),
            "file_access_after_hours":  float(file_after_hours),
            "sensitive_file_ratio":     float(sensitive_ratio),
            "usb_connected":            float(usb_connected),
            "usb_event_count":          float(usb_count),
            "usb_is_new_device":        float(usb_is_new),
            "network_connection_count": float(net_count),
            "unique_destinations":      float(len(dests)),
            "bytes_transferred_total":  float(bytes_log),
            "has_unusual_port":         float(unusual_port),
            "hour_sin":                 float(hour_sin),
            "hour_cos":                 float(hour_cos),
            "day_sin":                  float(day_sin),
        })

    df = pd.DataFrame(rows)
    print(f"[finetune] Extracted {len(df)} session feature rows")
    return df


# ================================================================
# STEP 3 — PRINT BEHAVIOUR ANALYSIS REPORT
# ================================================================

def print_behaviour_analysis(df: pd.DataFrame):
    """
    Prints a human-readable summary of the user's behaviour patterns.
    This is what the model will learn as "normal."
    """
    print("\n" + "=" * 60)
    print("  YOUR BEHAVIOUR PROFILE (what the model will learn)")
    print("=" * 60)

    for user_id in df["userId"].unique():
        udf = df[df["userId"] == user_id]
        print(f"\nUser: {user_id}")
        print(f"  Total sessions analysed: {len(udf)}")

        # Login patterns
        avg_hour = udf["login_hour"].mean()
        print(f"\n  LOGIN PATTERNS:")
        print(f"    Average login hour:     {avg_hour:.1f}:00 "
              f"({'morning' if avg_hour < 12 else 'afternoon' if avg_hour < 17 else 'evening'})")
        print(f"    After-hours sessions:   {udf['is_after_hours'].sum():.0f} "
              f"({udf['is_after_hours'].mean()*100:.0f}% of sessions)")
        print(f"    Login success rate:     {udf['login_success_rate'].mean()*100:.0f}%")

        # Working hours distribution
        hour_dist = udf["login_hour"].value_counts().sort_index()
        peak_hours = hour_dist.nlargest(3).index.tolist()
        print(f"    Peak activity hours:    {', '.join(f'{h}:00' for h in sorted(peak_hours))}")

        # File access patterns
        print(f"\n  FILE ACCESS PATTERNS:")
        print(f"    Avg files/hour:         {udf['file_access_count'].mean():.1f}")
        print(f"    Max files in one hour:  {udf['file_access_count'].max():.0f}")
        print(f"    Avg write ratio:        {udf['file_write_ratio'].mean()*100:.0f}%")
        print(f"    Avg delete ratio:       {udf['file_delete_ratio'].mean()*100:.0f}%")
        print(f"    Sensitive file access:  {udf['sensitive_file_ratio'].mean()*100:.0f}% of files")

        # USB patterns
        usb_sessions = udf[udf["usb_connected"] == 1.0]
        print(f"\n  USB PATTERNS:")
        print(f"    Sessions with USB:      {len(usb_sessions)} "
              f"({len(usb_sessions)/len(udf)*100:.0f}% of sessions)")

        # Network patterns
        print(f"\n  NETWORK PATTERNS:")
        print(f"    Avg connections/hour:   {udf['network_connection_count'].mean():.1f}")
        print(f"    Avg destinations/hour:  {udf['unique_destinations'].mean():.1f}")

        # Anomaly thresholds (what will trigger an alert)
        print(f"\n  ANOMALY THRESHOLDS (what will flag as suspicious):")
        print(f"    File access > {udf['file_access_count'].mean() + 3*udf['file_access_count'].std():.0f} files/hour")
        print(f"    Login before {max(0, int(udf['login_hour'].mean() - 2*udf['login_hour'].std()))}:00 or after {min(23, int(udf['login_hour'].mean() + 2*udf['login_hour'].std()))}:00")
        print(f"    Delete ratio > {min(1.0, udf['file_delete_ratio'].mean() + 3*udf['file_delete_ratio'].std())*100:.0f}%")

    print("\n" + "=" * 60)


# ================================================================
# STEP 4 — BUILD SEQUENCES AND FINE-TUNE THE MODEL
# ================================================================

def build_sequences_from_df(df: pd.DataFrame, sequence_length: int = SEQUENCE_LENGTH):
    """
    Builds sliding window sequences from the session DataFrame.
    """
    sequences = []
    for user_id in df["userId"].unique():
        user_df = df[df["userId"] == user_id].sort_values("hour_start")
        feature_matrix = user_df[FEATURE_NAMES].values.astype(np.float32)

        if len(feature_matrix) < sequence_length:
            # Pad with zeros if not enough sessions
            padding = np.zeros((sequence_length - len(feature_matrix), NUM_FEATURES), dtype=np.float32)
            feature_matrix = np.vstack([padding, feature_matrix])

        for i in range(len(feature_matrix) - sequence_length + 1):
            sequences.append(feature_matrix[i:i + sequence_length])

    arr = np.array(sequences, dtype=np.float32)
    print(f"[finetune] Built {len(arr)} sequences of shape {arr.shape}")
    return arr


def finetune_model(sequences: np.ndarray, existing_model, normaliser: FeatureNormaliser,
                   epochs: int = 20, batch_size: int = 16):
    """
    Fine-tunes the existing CERT-trained model on real data.
    Uses a low learning rate to preserve general knowledge
    while adapting to user-specific patterns.
    """
    import tensorflow as tf

    n, T, F = sequences.shape
    flat     = sequences.reshape(-1, F)

    # Use existing scaler if fitted, otherwise fit a new one
    if normaliser.is_fitted():
        flat_scaled = normaliser.transform(flat)
        print("[finetune] Using existing scaler (preserves CERT training scale)")
    else:
        flat_scaled = normaliser.fit_transform(flat)
        normaliser.save()
        print("[finetune] Fitted new scaler on real data")

    sequences_scaled = flat_scaled.reshape(n, T, F)

    from sklearn.model_selection import train_test_split
    if len(sequences_scaled) > 10:
        X_train, X_val = train_test_split(sequences_scaled, test_size=0.2, random_state=42)
    else:
        X_train = sequences_scaled
        X_val   = sequences_scaled

    print(f"[finetune] Fine-tuning: {X_train.shape[0]} train, {X_val.shape[0]} val sequences")
    print(f"[finetune] Using LOW learning rate (0.0001) to preserve CERT knowledge")

    # Recompile with very low learning rate for fine-tuning
    existing_model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=0.0001),
        loss="mse",
        metrics=["mae"],
    )

    history = existing_model.fit(
        X_train, X_train,
        validation_data=(X_val, X_val),
        epochs=epochs,
        batch_size=batch_size,
        callbacks=[
            tf.keras.callbacks.EarlyStopping(
                monitor="val_loss",
                patience=5,
                restore_best_weights=True,
                verbose=1,
            )
        ],
        verbose=1,
    )

    # Recalibrate threshold on validation set
    val_errors  = compute_reconstruction_errors(existing_model, X_val)
    new_threshold = compute_threshold(val_errors, k=THRESHOLD_K)

    print(f"\n[finetune] Fine-tuning complete!")
    print(f"[finetune] Final val_loss: {min(history.history['val_loss']):.6f}")
    print(f"[finetune] New threshold calibrated to your real data: {new_threshold:.6f}")

    return existing_model, new_threshold


# ================================================================
# STEP 5 — SAVE PER-USER BEHAVIOUR PROFILE TO MONGODB
# ================================================================

async def save_behaviour_profiles(df: pd.DataFrame):
    """
    Saves each user's behaviour profile to MongoDB.
    This is used by the dashboard to show "your normal pattern"
    and by the scoring worker for better anomaly context.
    """
    import motor.motor_asyncio
    client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)
    db     = client["uba_logs"]

    for user_id in df["userId"].unique():
        udf = df[df["userId"] == user_id]

        profile = {
            "userId":          user_id,
            "updatedAt":       datetime.utcnow(),
            "sessionCount":    len(udf),
            "dataFrom":        udf["hour_start"].min().isoformat(),
            "dataTo":          udf["hour_start"].max().isoformat(),

            # Login patterns
            "avgLoginHour":    float(udf["login_hour"].mean()),
            "stdLoginHour":    float(udf["login_hour"].std()),
            "peakHours":       udf["login_hour"].value_counts().nlargest(5).index.tolist(),
            "afterHoursRate":  float(udf["is_after_hours"].mean()),
            "loginSuccessRate":float(udf["login_success_rate"].mean()),

            # File access patterns
            "avgFilesPerHour": float(udf["file_access_count"].mean()),
            "maxFilesPerHour": float(udf["file_access_count"].max()),
            "stdFilesPerHour": float(udf["file_access_count"].std()),
            "avgWriteRatio":   float(udf["file_write_ratio"].mean()),
            "avgDeleteRatio":  float(udf["file_delete_ratio"].mean()),
            "avgSensitiveRatio": float(udf["sensitive_file_ratio"].mean()),

            # USB patterns
            "usbSessionRate":  float(udf["usb_connected"].mean()),

            # Network patterns
            "avgNetConnections":  float(udf["network_connection_count"].mean()),
            "avgDestinations":    float(udf["unique_destinations"].mean()),

            # Computed anomaly thresholds for this user
            "thresholds": {
                "maxNormalFilesPerHour": float(
                    udf["file_access_count"].mean() + 3 * udf["file_access_count"].std()
                ),
                "normalLoginHourMin": max(0, int(
                    udf["login_hour"].mean() - 2 * udf["login_hour"].std()
                )),
                "normalLoginHourMax": min(23, int(
                    udf["login_hour"].mean() + 2 * udf["login_hour"].std()
                )),
                "maxNormalDeleteRatio": float(
                    min(1.0, udf["file_delete_ratio"].mean() + 3 * udf["file_delete_ratio"].std())
                ),
            }
        }

        await db["user_behaviour_profiles"].update_one(
            {"userId": user_id},
            {"$set": profile},
            upsert=True
        )
        print(f"[finetune] Saved behaviour profile for {user_id} to MongoDB")

    client.close()


# ================================================================
# MAIN — Run the full fine-tuning pipeline
# ================================================================

async def main():
    print("\n" + "=" * 60)
    print("  UBA — Fine-tuning on Your Real Data")
    print("=" * 60)

    # Check model exists
    if not model_exists():
        print("[finetune] ERROR: No trained model found.")
        print("[finetune] Run this first: python -m anomaly_detection.model.trainer")
        return

    # Step 1: Fetch real logs
    print("\n[Step 1/5] Fetching your real logs from MongoDB...")
    logs = await fetch_real_logs(days_back=30)

    if len(logs) < 10:
        print(f"[finetune] Only {len(logs)} logs found.")
        print("[finetune] Need at least 10 logs. Keep collector running and try again tomorrow.")
        return

    # Step 2: Build session features
    print("\n[Step 2/5] Building session features from your activity...")
    df = build_session_features_from_logs(logs)

    if len(df) < 3:
        print("[finetune] Not enough session windows. Need at least 3 hours of data.")
        return

    # Step 3: Print behaviour analysis
    print("\n[Step 3/5] Analysing your behaviour patterns...")
    print_behaviour_analysis(df)

    # Step 4: Load existing model and fine-tune
    print("\n[Step 4/5] Loading existing model and fine-tuning on your real data...")
    model, old_threshold, metadata = load_model("latest")
    print(f"[finetune] Loaded model version: {metadata.get('version')}")
    print(f"[finetune] Old threshold: {old_threshold:.6f}")

    normaliser = FeatureNormaliser()
    normaliser.load()

    sequences = build_sequences_from_df(df)

    if len(sequences) < 2:
        print("[finetune] Not enough sequences for training. Collect more data first.")
        print("[finetune] Saving behaviour profile anyway...")
    else:
        fine_tuned_model, new_threshold = finetune_model(
            sequences, model, normaliser, epochs=20, batch_size=16
        )

        # Save fine-tuned model
        version_tag = f"finetuned_{datetime.now().strftime('%Y%m%d_%H%M')}"
        save_model(fine_tuned_model, new_threshold, version_tag)
        print(f"\n[finetune] Model saved as: {version_tag}")
        print(f"[finetune] Old threshold: {old_threshold:.6f}")
        print(f"[finetune] New threshold: {new_threshold:.6f}")
        normaliser.save()

    # Step 5: Save behaviour profiles
    print("\n[Step 5/5] Saving your behaviour profile to MongoDB...")
    await save_behaviour_profiles(df)

    print("\n" + "=" * 60)
    print("  Fine-tuning Complete!")
    print("=" * 60)
    print("\nThe model now knows YOUR specific patterns:")
    print("  - Your normal login hours")
    print("  - Your typical file access frequency")
    print("  - Your working hour patterns")
    print("  - Your normal network behaviour")
    print("\nRestart anomaly-detection-service to use the new model:")
    print("  uvicorn anomaly_detection.main:app --host 0.0.0.0 --port 5001 --reload")
    print("\nYour behaviour profile is now visible in MongoDB:")
    print("  http://localhost:8081 -> uba_logs -> user_behaviour_profiles")


if __name__ == "__main__":
    asyncio.run(main())
