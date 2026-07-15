/**
 * scoringWorker.js
 * ----------------
 * Runs every SCORING_INTERVAL_MINUTES.
 * For each active user with recent logs:
 *   1. Fetches their last 10 hourly session features from MongoDB
 *   2. Sends to anomaly-detection-service for scoring
 *   3. Creates an Alert document if risk score >= LOW threshold
 *   4. Calls notification-service for HIGH/CRITICAL alerts
 */

const mongoose = require("mongoose");
const axios    = require("axios");
const cron     = require("node-cron");
const Alert    = require("../models/Alert");

const ANOMALY_URL      = process.env.ANOMALY_SERVICE_URL || "http://localhost:5001";
const NOTIF_URL        = process.env.NOTIFICATION_SERVICE_URL || "http://localhost:4002";
const INTERVAL_MINUTES = parseInt(process.env.SCORING_INTERVAL_MINUTES || "1", 10);

// ---- Fetch users active in the last N minutes ----
async function getActiveUsers(sinceMinutes = 10) {
  const since = new Date(Date.now() - sinceMinutes * 60 * 1000);
  const db    = mongoose.connection.db;
  const users = await db
    .collection("activitylogs")
    .distinct("userId", { eventTimestamp: { $gte: since } });
  return users;
}

// ---- Build hourly session windows for a user ----
async function buildSessionWindows(userId, hoursBack = 10) {
  const since = new Date(Date.now() - hoursBack * 60 * 60 * 1000);
  const db    = mongoose.connection.db;

  const logs = await db
    .collection("activitylogs")
    .find({ userId, eventTimestamp: { $gte: since } })
    .sort({ eventTimestamp: 1 })
    .toArray();

  if (logs.length === 0) return [];

  // Group into hourly buckets
  const buckets = {};
  for (const log of logs) {
    const ts  = new Date(log.eventTimestamp);
    const key = `${ts.getFullYear()}-${ts.getMonth()}-${ts.getDate()}-${ts.getHours()}`;
    if (!buckets[key]) {
      buckets[key] = {
        windowStart: new Date(ts.getFullYear(), ts.getMonth(), ts.getDate(), ts.getHours()),
        events: [],
      };
    }
    buckets[key].events.push(log);
  }

  return Object.values(buckets).sort(
    (a, b) => a.windowStart - b.windowStart
  );
}

// ---- Extract features from a session window ----
function extractFeatures(session) {
  const events  = session.events;
  const hour    = session.windowStart.getHours();
  const dow     = session.windowStart.getDay();

  const loginEvents  = events.filter(e => e.eventType === "login");
  const fileEvents   = events.filter(e => e.eventType === "file_access");
  const usbEvents    = events.filter(e => e.eventType === "usb");
  const netEvents    = events.filter(e => e.eventType === "network");

  // Login features
  const loginCount       = loginEvents.length;
  const successLogins    = loginEvents.filter(e => e.details?.success).length;
  const loginSuccessRate = loginCount > 0 ? successLogins / loginCount : 1.0;
  const isAfterHours     = (hour < 8 || hour > 20) ? 1.0 : 0.0;

  // File features
  const fileCount     = fileEvents.length;
  const writeActions  = ["write", "append", "create"];
  const writeCount    = fileEvents.filter(e => writeActions.includes(e.details?.action)).length;
  const deleteCount   = fileEvents.filter(e => e.details?.action === "delete").length;
  const fileWriteRatio  = fileCount > 0 ? writeCount / fileCount : 0;
  const fileDeleteRatio = fileCount > 0 ? deleteCount / fileCount : 0;

  const sensitiveExts   = [".pdf",".docx",".xlsx",".zip",".csv",".pptx",".key",".pem",".sql",".db"];
  const filePaths       = fileEvents.map(e => e.details?.filePath || "");
  const uniqueFiles     = new Set(filePaths.filter(Boolean)).size;
  const sensitiveCount  = filePaths.filter(p =>
    sensitiveExts.some(ext => p.toLowerCase().endsWith(ext))
  ).length;
  const sensitiveRatio  = fileCount > 0 ? sensitiveCount / fileCount : 0;
  const fileAfterHours  = fileCount > 0 && isAfterHours ? 1.0 : 0.0;

  // USB features
  const usbCount      = usbEvents.length;
  const usbConnected  = usbCount > 0 ? 1.0 : 0.0;
  const usbIsNew      = usbEvents.some(e => e.details?.isNewDevice) ? 1.0 : 0.0;

  // Network features
  const netCount      = netEvents.length;
  const destinations  = new Set(netEvents.map(e => e.details?.destination).filter(Boolean));
  const totalBytes    = netEvents.reduce((s, e) => s + (e.details?.bytesTransferred || 0), 0);
  const bytesLog      = Math.log10(totalBytes + 1);
  const unusualPort   = netEvents.some(e => e.details?.isUnusualPort) ? 1.0 : 0.0;

  // Cyclical time
  const hourSin = Math.sin(2 * Math.PI * hour / 24);
  const hourCos = Math.cos(2 * Math.PI * hour / 24);
  const daySin  = Math.sin(2 * Math.PI * dow / 7);

  return {
    login_hour:               hour,
    login_day_of_week:        dow,
    login_success_rate:       loginSuccessRate,
    login_count:              loginCount,
    is_after_hours:           isAfterHours,
    file_access_count:        fileCount,
    file_write_ratio:         fileWriteRatio,
    file_delete_ratio:        fileDeleteRatio,
    unique_files_accessed:    uniqueFiles,
    file_access_after_hours:  fileAfterHours,
    sensitive_file_ratio:     sensitiveRatio,
    usb_connected:            usbConnected,
    usb_event_count:          usbCount,
    usb_is_new_device:        usbIsNew,
    network_connection_count: netCount,
    unique_destinations:      destinations.size,
    bytes_transferred_total:  bytesLog,
    has_unusual_port:         unusualPort,
    hour_sin:                 hourSin,
    hour_cos:                 hourCos,
    day_sin:                  daySin,
  };
}

// ---- Check if alert already exists for this session ----
async function alertExists(userId, windowStart) {
  const windowEnd = new Date(windowStart.getTime() + 60 * 60 * 1000);
  const existing  = await Alert.findOne({
    userId,
    sessionWindowStart: { $gte: windowStart, $lt: windowEnd },
  });
  return !!existing;
}

// ---- Send to notification-service ----
async function sendNotification(alert) {
  try {
    await axios.post(`${NOTIF_URL}/api/notify/telegram`, {
      alertId:   alert._id.toString(),
      userId:    alert.userId,
      severity:  alert.severity,
      riskScore: alert.riskScore,
      topReason: alert.topReason,
      sessionWindowStart: alert.sessionWindowStart,
    }, { timeout: 5000 });
  } catch (err) {
    console.error(`[scoring-worker] Telegram notification failed: ${err.message}`);
  }
}

// ---- Main scoring cycle ----
async function runScoringCycle() {
  console.log(`[scoring-worker] Cycle started at ${new Date().toISOString()}`);

  let activeUsers;
  try {
    activeUsers = await getActiveUsers(INTERVAL_MINUTES + 2);
  } catch (err) {
    console.error(`[scoring-worker] Failed to get active users: ${err.message}`);
    return;
  }

  if (activeUsers.length === 0) {
    console.log("[scoring-worker] No active users this cycle");
    return;
  }

  console.log(`[scoring-worker] Processing ${activeUsers.length} users`);

  for (const userId of activeUsers) {
    try {
      const windows = await buildSessionWindows(userId, 10);
      if (windows.length === 0) continue;

      // Build session list for the ML service
      const sessions = windows.map(w => ({
        window_start: w.windowStart.toISOString(),
        features:     extractFeatures(w),
      }));

      // Call anomaly-detection-service
      let scoreResponse;
      try {
        const res = await axios.post(
          `${ANOMALY_URL}/api/anomaly/score`,
          { user_id: userId, sessions },
          { timeout: 15000 }
        );
        scoreResponse = res.data;
      } catch (err) {
        if (err.code === "ECONNREFUSED") {
          console.warn("[scoring-worker] anomaly-detection-service not reachable — is it running?");
        } else {
          console.error(`[scoring-worker] Scoring failed for ${userId}: ${err.message}`);
        }
        continue;
      }

      // Process each scored session
      for (const scored of scoreResponse.scored_sessions || []) {
        if (!scored.severity) continue; // below LOW threshold

        const windowStart = new Date(scored.window_start);
        if (await alertExists(userId, windowStart)) continue;

        // Create alert in MongoDB
        const alert = await Alert.create({
          userId,
          sourceHost:             windows[windows.length - 1]?.events[0]?.sourceHost || "unknown",
          sessionWindowStart:     windowStart,
          riskScore:              scored.risk_score,
          severity:               scored.severity,
          reconstructionError:    scored.reconstruction_error,
          normalisedAnomalyScore: scored.normalised_anomaly_score,
          peerDeviationScore:     scored.peer_deviation_score,
          patternMatchScore:      scored.pattern_match_score,
          topReason:              scored.top_reason,
          shapValues:             scored.shap_values,
        });

        console.log(
          `[scoring-worker] ⚠️  ${scored.severity} alert created for ${userId} ` +
          `| score=${scored.risk_score} | ${scored.top_reason}`
        );

        // Send Telegram for HIGH and CRITICAL only
        if (["HIGH", "CRITICAL"].includes(scored.severity)) {
          await sendNotification(alert);
        }
      }
    } catch (err) {
      console.error(`[scoring-worker] Error processing ${userId}: ${err.message}`);
    }
  }

  console.log("[scoring-worker] Cycle complete");
}

// ---- Start scheduler ----
function startScoringWorker() {
  const intervalExpr = `*/${INTERVAL_MINUTES} * * * *`;
  console.log(`[scoring-worker] Starting. Scoring every ${INTERVAL_MINUTES} minute(s).`);
  runScoringCycle(); // run immediately on startup
  cron.schedule(intervalExpr, runScoringCycle);
}

module.exports = { startScoringWorker, runScoringCycle };
