"""
session_builder.py
------------------
Reads raw activity logs from MongoDB and groups them into
1-hour session windows per user.

A "session" = all events for one userId within one calendar hour.
Example: LENOVO's activity between 09:00 and 10:00 = one session.
"""

from datetime import datetime, timezone
from typing import List, Dict, Any
import motor.motor_asyncio
from anomaly_detection.config import MONGO_URI


def get_mongo_client():
    return motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)


async def get_sessions_for_user(
    user_id: str,
    window_start: datetime,
    window_end: datetime,
) -> List[Dict[str, Any]]:
    """
    Returns all raw log events for a user within the given time window,
    grouped into hourly sessions.

    Returns a list of session dicts, each containing:
      - window_start: datetime
      - window_end:   datetime
      - events:       list of raw MongoDB documents
    """
    client = get_mongo_client()
    db = client["uba_logs"]
    collection = db["activitylogs"]

    cursor = collection.find({
        "userId": user_id,
        "eventTimestamp": {
            "$gte": window_start,
            "$lte": window_end,
        }
    }).sort("eventTimestamp", 1)

    events = await cursor.to_list(length=10000)
    client.close()

    if not events:
        return []

    # Group into hourly buckets
    sessions: Dict[str, Dict] = {}

    for event in events:
        ts = event["eventTimestamp"]
        if isinstance(ts, str):
            ts = datetime.fromisoformat(ts)

        # Key = YYYY-MM-DD-HH (one bucket per hour)
        bucket_key = ts.strftime("%Y-%m-%d-%H")

        if bucket_key not in sessions:
            hour_start = ts.replace(minute=0, second=0, microsecond=0)
            sessions[bucket_key] = {
                "window_start": hour_start,
                "window_end": hour_start.replace(hour=(hour_start.hour + 1) % 24),
                "events": [],
            }
        sessions[bucket_key]["events"].append(event)

    return list(sessions.values())


async def get_users_with_recent_activity(since: datetime) -> List[str]:
    """
    Returns a list of userIds that have had activity since `since`.
    Used by the feature worker to know which users to process.
    """
    client = get_mongo_client()
    db = client["uba_logs"]
    collection = db["activitylogs"]

    user_ids = await collection.distinct("userId", {
        "eventTimestamp": {"$gte": since}
    })
    client.close()
    return user_ids


async def get_known_usb_devices(user_id: str) -> set:
    """
    Returns the set of USB deviceIds this user has used before.
    Used to compute usb_is_new_device feature.
    Looks at ALL historical logs, not just the current window.
    """
    client = get_mongo_client()
    db = client["uba_logs"]
    collection = db["activitylogs"]

    cursor = collection.find({
        "userId": user_id,
        "eventType": "usb",
    }, {"details.deviceId": 1})

    docs = await cursor.to_list(length=10000)
    client.close()

    known = set()
    for doc in docs:
        device_id = doc.get("details", {}).get("deviceId")
        if device_id:
            known.add(device_id)
    return known
