"""
peer_group.py
-------------
Compares a user's session features against their peer group
(colleagues in the same department/role) to reduce false positives.

If the whole department worked late tonight, flagging one person
for "after hours activity" is a false positive. This module
detects that case and adjusts the score down.
"""

import numpy as np
from typing import Dict, List, Optional
import motor.motor_asyncio
from anomaly_detection.config import MONGO_URI, PEER_GROUP_MIN, FEATURE_NAMES
from datetime import datetime, timedelta


def get_mongo_client():
    return motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)


async def get_peer_group_features(
    user_id: str,
    department: Optional[str],
    window_start: datetime,
) -> List[Dict[str, float]]:
    """
    Fetches session features for all users in the same department
    for the same hour window (excluding the target user).

    Returns a list of feature dicts. Empty list if no peer data found.
    """
    if not department:
        return []

    client = get_mongo_client()
    db = client["uba_logs"]

    window_end = window_start + timedelta(hours=1)

    # Get all users in this department (except the target user)
    users_in_dept = await db["user_profiles"].distinct(
        "userId",
        {"department": department, "userId": {"$ne": user_id}}
    )

    if not users_in_dept:
        client.close()
        return []

    # Get their pre-computed session features for this window
    cursor = db["session_features"].find({
        "userId": {"$in": users_in_dept},
        "window_start": {
            "$gte": window_start - timedelta(minutes=5),
            "$lte": window_start + timedelta(minutes=5),
        }
    })

    docs = await cursor.to_list(length=500)
    client.close()

    peer_features = []
    for doc in docs:
        if "features" in doc and isinstance(doc["features"], dict):
            peer_features.append(doc["features"])

    return peer_features


def compute_peer_deviation_score(
    user_features: Dict[str, float],
    peer_feature_list: List[Dict[str, float]],
) -> float:
    """
    Computes how far this user's behaviour is from their peer group.

    Returns a score in [0.0, 1.0]:
      0.0 = user is behaving identically to peers
      1.0 = user is a major outlier compared to peers

    Returns 0.5 (neutral) if there are not enough peers to compare against.
    """
    if len(peer_feature_list) < PEER_GROUP_MIN:
        return 0.5  # Neutral: not enough data to draw conclusions

    # Build numpy arrays in consistent feature order
    user_vec  = np.array([user_features.get(f, 0.0) for f in FEATURE_NAMES], dtype=np.float32)
    peer_vecs = np.array(
        [[pf.get(f, 0.0) for f in FEATURE_NAMES] for pf in peer_feature_list],
        dtype=np.float32
    )

    peer_mean = np.mean(peer_vecs, axis=0)
    peer_std  = np.std(peer_vecs, axis=0) + 1e-8  # avoid division by zero

    # User's deviation in standard-deviation units
    user_deviation = np.mean(np.abs(user_vec - peer_mean) / peer_std)

    # Normalise: deviation of 2+ standard deviations = score of 1.0
    score = min(1.0, user_deviation / 2.0)
    return float(score)
