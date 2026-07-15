require("dotenv").config();
const mongoose = require("mongoose");
const axios = require("axios");
const cron = require("node-cron");
const Alert = require("../models/Alert");

const ANOMALY_URL = process.env.ANOMALY_SERVICE_URL || "http://localhost:5001";
const NOTIF_URL = process.env.NOTIFICATION_SERVICE_URL || "http://localhost:4002";
const INTERVAL_MINUTES = parseInt(process.env.SCORING_INTERVAL_MINUTES || "1", 10);

// --- Get users with ANY logs in last 24 hours ---
async function getActiveUsers() {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const db = mongoose.connection.db;
  const users = await db
    .collection("activitylogs")
    .distinct("userId", { eventTimestamp: { $gte: since } });
  return users;
}

// --- Build hourly session windows for a user (last 24h) ---
async function buildSessionWindows(userId) {
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const db = mongoose.connection.db;

  const logs = await db
    .collection("activitylogs")
    .find({ userId, eventTimestamp: { $gte: since } })
    .sort({ eventTimestamp: 1 })
    .toArray();

  if (logs.length === 0) return [];

  const buckets = {};
  for (const log of logs) {
    const ts = new Date(log.eventTimestamp);
    const key = `${ts.getFullYear()}-${ts.getMonth()}-${ts.getDate()}-${ts.getHours()}`;
    if (!buckets[key]) {
      buckets[key] = {
        windowStart: new Date(ts.getFullYear(), ts.getMonth(), ts.getDate(), ts.getHours()),
        events: [],
      };
    }
    buckets[key].events.push(log);
  }

  return Object.values(buckets).sort((a, b) => a.windowStart - b.windowStart);
}

// --- Extract 21 features from one session window ---
function extractFeatures(session) {
  const events = session.events;
  const hour = session.windowStart.getHours();
  const dow = session.windowStart.getDay();

  const loginEvents = events.filter(e => e.eventType === "login");
  const fileEvents = events.filter(e => e.eventType === "file_access");
  const usbEvents = events.filter(e => e.eventType === "usb");
  const netEvents = events.filter(e => e.eventType === "network");

  const loginCount = loginEvents.length;
  const successLogins = loginEvents.filter(e => e.details?.success === true).length;
  const loginSuccessRate = loginCount > 0 ? successLogins / loginCount : 1.0;
  const isAfterHours = (hour < 8 || hour > 20) ? 1.0 : 0.0;

  const fileCount = fileEvents.length;
  const writeActions = ["write", "append", "create"];
  const writeCount = fileEvents.filter(e => writeActions.includes(e.details?.action)).length;
  const deleteCount = fileEvents.filter(e => e.details?.action === "delete").length;
  const fileWriteRatio = fileCount > 0 ? writeCount / fileCount : 0;
  const fileDeleteRatio = fileCount > 0 ? deleteCount / fileCount : 0;

  const sensitiveExts = [".pdf", ".docx", ".xlsx", ".zip", ".csv", ".pptx", ".key", ".pem", ".sql", ".db"];
  const filePaths = fileEvents.map(e => e.details?.filePath || "");
  const uniqueFiles = new Set(filePaths.filter(Boolean)).size;
  const sensitiveCount = filePaths.filter(p =>
    sensitiveExts.some(ext => p.toLowerCase().endsWith(ext))
  ).length;
  const sensitiveRatio = fileCount > 0 ? sensitiveCount / fileCount : 0;
  const fileAfterHours = fileCount > 0 && isAfterHours ? 1.0 : 0.0;

  const usbCount = usbEvents.length;
  const usbConnected = usbCount > 0 ? 1.0 : 0.0;
  const usbIsNew = usbEvents.some(e => e.details?.isUnusualPort ||
    e.details?.action === "connected") ? 1.0 : 0.0;

  const netCount = netEvents.length;
  const dests = new Set(netEvents.map(e => e.details?.destination).filter(Boolean));
  const totalBytes = netEvents.reduce((s, e) => s + (e.details?.bytesTransferred || 0), 0);
  const bytesLog = Math.log10(totalBytes + 1);
  const unusualPort = netEvents.some(e => e.details?.isUnusualPort === true) ? 1.0 : 0.0;

  const hourSin = Math.sin(2 * Math.PI * hour / 24);
  const hourCos = Math.cos(2 * Math.PI * hour / 24);
  const daySin = Math.sin(2 * Math.PI * dow / 7);

  return {
    login_hour: hour,
    login_day_of_week: dow,
    login_success_rate: loginSuccessRate,
    login_count: loginCount,
    is_after_hours: isAfterHours,
    file_access_count: fileCount,
    file_write_ratio: fileWriteRatio,
    file_delete_ratio: fileDeleteRatio,
    unique_files_accessed: uniqueFiles,
    file_access_after_hours: fileAfterHours,
    sensitive_file_ratio: sensitiveRatio,
    usb_connected: usbConnected,
    usb_event_count: usbCount,
    usb_is_new_device: usbIsNew,
    network_connection_count: netCount,
    unique_destinations: dests.size,
    bytes_transferred_total: bytesLog,
    has_unusual_port: unusualPort,
    hour_sin: hourSin,
    hour_cos: hourCos,
    day_sin: daySin,
  };
}

// --- Check if alert already exists for this session ---
async function alertExists(userId, windowStart) {
  const windowEnd = new Date(windowStart.getTime() + 60 * 60 * 1000);
  return !!(await Alert.findOne({
    userId,
    sessionWindowStart: { $gte: windowStart, $lt: windowEnd },
  }));
}

// --- Build detailed reason text ---// Replace the buildDetailedReason function in:
// alert-service/src/workers/scoringWorker.js
//
// FIND this function and REPLACE it entirely with the code below.
// The function starts with:
//   function buildDetailedReason(features, shapValues) {
// and ends with the closing }

function buildDetailedReason(features, shapValues) {
  const reasons = [];
  const f = features || {};

  // --- Time-based signals ---
  const hour = f.login_hour;
  if (f.is_after_hours === 1.0) {
    if (hour >= 0 && hour <= 5) {
      reasons.push(`Login at ${hour}:00am — deep night activity (2am-5am window)`);
    } else if (hour >= 21) {
      reasons.push(`Login at ${hour}:00pm — late night activity outside working hours`);
    } else {
      reasons.push(`Activity detected outside normal working hours (8am-8pm)`);
    }
  }

  // --- File access signals ---
  const fileCount = Math.round(f.file_access_count || 0);
  const deleteRatio = f.file_delete_ratio || 0;
  const writeRatio = f.file_write_ratio || 0;
  const sensitiveRatio = f.sensitive_file_ratio || 0;

  if (fileCount > 100) {
    reasons.push(`${fileCount} file operations in 1 hour — extremely high volume (normal is under 30)`);
  } else if (fileCount > 50) {
    reasons.push(`${fileCount} file operations in 1 hour — above normal activity`);
  } else if (fileCount > 20) {
    reasons.push(`${fileCount} file operations detected in this session`);
  }

  if (deleteRatio > 0.5) {
    const deletedCount = Math.round(fileCount * deleteRatio);
    reasons.push(`${deletedCount} files deleted (${Math.round(deleteRatio * 100)}% of all file activity) — potential data destruction`);
  } else if (deleteRatio > 0.2) {
    const deletedCount = Math.round(fileCount * deleteRatio);
    reasons.push(`${deletedCount} file deletions detected in this session`);
  }

  if (writeRatio > 0.5 && fileCount > 20) {
    reasons.push(`High write activity — ${Math.round(fileCount * writeRatio)} files modified`);
  }

  if (sensitiveRatio > 0.5 && fileCount > 5) {
    reasons.push(`${Math.round(sensitiveRatio * 100)}% of accessed files are sensitive types (PDF, ZIP, CSV, DOCX)`);
  } else if (sensitiveRatio > 0.2 && fileCount > 10) {
    reasons.push(`Sensitive files accessed (PDF/ZIP/CSV/DOCX) in this session`);
  }

  // --- USB signals ---
  if (f.usb_is_new_device === 1.0) {
    reasons.push(`USB device connected — first time this device has been used by this user`);
  } else if (f.usb_connected === 1.0) {
    const usbCount = Math.round(f.usb_event_count || 1);
    reasons.push(`USB device connected (${usbCount} USB event${usbCount > 1 ? "s" : ""} in this session)`);
  }

  // --- Login signals ---
  const loginCount = Math.round(f.login_count || 0);
  const successRate = f.login_success_rate !== undefined ? f.login_success_rate : 1;

  if (successRate < 0.3 && loginCount > 2) {
    const failCount = Math.round(loginCount * (1 - successRate));
    reasons.push(`${failCount} failed login attempts out of ${loginCount} total — possible brute force`);
  } else if (successRate < 0.6 && loginCount > 1) {
    reasons.push(`Multiple failed login attempts detected (${Math.round((1 - successRate) * 100)}% failure rate)`);
  }

  if (loginCount > 5) {
    reasons.push(`${loginCount} login events in 1 hour — unusually frequent authentication`);
  }

  // --- Network signals ---
  const netCount = Math.round(f.network_connection_count || 0);
  const destCount = Math.round(f.unique_destinations || 0);
  const bytesLog = f.bytes_transferred_total || 0;

  if (f.has_unusual_port === 1.0) {
    reasons.push(`Network connection on non-standard port detected — potential data exfiltration channel`);
  }

  if (destCount > 15) {
    reasons.push(`Connected to ${destCount} different network destinations — unusually broad network reach`);
  } else if (destCount > 8) {
    reasons.push(`${destCount} unique network destinations contacted in this session`);
  }

  if (bytesLog > 7) {
    reasons.push(`Large data transfer detected over network (over 10MB in 1 hour)`);
  } else if (bytesLog > 6) {
    reasons.push(`Significant data transfer detected over network (over 1MB)`);
  }

  // --- Combination signals (most suspicious) ---
  if (f.usb_connected === 1.0 && fileCount > 20) {
    reasons.push(`COMBINATION: USB connected while accessing ${fileCount} files — classic data exfiltration pattern`);
  }

  if (f.is_after_hours === 1.0 && fileCount > 10) {
    reasons.push(`COMBINATION: File access activity at unusual hours — ${fileCount} operations after hours`);
  }

  if (f.is_after_hours === 1.0 && f.usb_connected === 1.0) {
    reasons.push(`COMBINATION: USB activity outside working hours — high-risk behaviour pattern`);
  }

  // --- Fallback: always give something useful ---
  if (reasons.length === 0) {
    const details = [];
    if (loginCount > 0) details.push(`${loginCount} login event${loginCount > 1 ? "s" : ""}`);
    if (fileCount > 0) details.push(`${fileCount} file operation${fileCount > 1 ? "s" : ""}`);
    if (netCount > 0) details.push(`${netCount} network connection${netCount > 1 ? "s" : ""}`);
    if (f.usb_connected === 1.0) details.push("USB activity");

    if (details.length > 0) {
      reasons.push(
        `Session behaviour deviates from learned baseline: ${details.join(", ")} ` +
        `detected at ${hour !== undefined ? hour + ":00" : "unknown time"}`
      );
    } else {
      reasons.push("Behavioural pattern score exceeds anomaly threshold — review session activity");
    }
  }

  return reasons.join(" | ");
}



// --- Send notification ---
async function sendNotification(alert, features) {
  try {
    await axios.post(`${NOTIF_URL}/api/notify/telegram`, {
      alertId: alert._id.toString(),
      userId: alert.userId,
      severity: alert.severity,
      riskScore: alert.riskScore,
      topReason: alert.topReason,
      sessionWindowStart: alert.sessionWindowStart,
      features: features,
      eventCounts: {
        login: Math.round(features.login_count),
        file_access: Math.round(features.file_access_count),
        usb: Math.round(features.usb_event_count),
        network: Math.round(features.network_connection_count),
      },
    }, { timeout: 8000 });
    console.log(`[scoring-worker] 📱 Telegram sent for ${alert.severity} alert`);
  } catch (err) {
    console.error(`[scoring-worker] Telegram failed: ${err.message}`);
  }
}

// --- Main scoring cycle ---
async function runScoringCycle() {
  const cycleStart = new Date();
  console.log(`\n[scoring-worker] ─── Cycle at ${cycleStart.toLocaleTimeString()} ───`);

  let users;
  try {
    users = await getActiveUsers();
  } catch (err) {
    console.error(`[scoring-worker] DB error: ${err.message}`);
    return;
  }

  if (users.length === 0) {
    console.log("[scoring-worker] No users with activity in last 24h");
    return;
  }

  console.log(`[scoring-worker] Found ${users.length} user(s): ${users.join(", ")}`);

  for (const userId of users) {
    try {
      const windows = await buildSessionWindows(userId);
      if (windows.length === 0) continue;

      console.log(`[scoring-worker] ${userId}: ${windows.length} session windows`);

      const sessions = windows.map(w => ({
        window_start: w.windowStart.toISOString(),
        features: extractFeatures(w),
      }));

      // Call anomaly-detection-service
      let scoreResponse;
      try {
        const res = await axios.post(
          `${ANOMALY_URL}/api/anomaly/score`,
          { user_id: userId, sessions },
          { timeout: 20000 }
        );
        scoreResponse = res.data;
        console.log(`[scoring-worker] ML responded for ${userId}`);
      } catch (err) {
        if (err.code === "ECONNREFUSED") {
          console.warn(`[scoring-worker] ⚠️  anomaly-detection-service not reachable on ${ANOMALY_URL}`);
        } else {
          console.error(`[scoring-worker] ML call failed: ${err.message}`);
        }
        continue;
      }

      const scoredSessions = scoreResponse.scored_sessions || [];
      console.log(`[scoring-worker] ${userId}: ${scoredSessions.length} sessions scored`);

      for (const scored of scoredSessions) {
        const riskScore = scored.risk_score;
        const severity = scored.severity;

        console.log(`[scoring-worker] ${userId} window ${scored.window_start}: score=${riskScore} severity=${severity || "none"}`);

        if (!severity) continue;

        const windowStart = new Date(scored.window_start);
        if (await alertExists(userId, windowStart)) {
          console.log(`[scoring-worker] Alert already exists for this window, skipping`);
          continue;
        }

        // Find matching session features for detailed reason
        const matchingSession = sessions.find(s =>
          Math.abs(new Date(s.window_start) - windowStart) < 60 * 60 * 1000
        );
        const features = matchingSession?.features || {};
        const detailedReason = buildDetailedReason(features, scored.shap_values);

        const alert = await Alert.create({
          userId,
          sourceHost: windows[windows.length - 1]?.events[0]?.sourceHost || "DESKTOP-GQ29A01",
          sessionWindowStart: windowStart,
          riskScore,
          severity,
          reconstructionError: scored.reconstruction_error,
          normalisedAnomalyScore: scored.normalised_anomaly_score,
          peerDeviationScore: scored.peer_deviation_score,
          patternMatchScore: scored.pattern_match_score,
          topReason: detailedReason,
          shapValues: scored.shap_values,
        });

        console.log(`[scoring-worker] ✅ ${severity} ALERT created for ${userId} | score=${riskScore}`);
        console.log(`[scoring-worker]    Reason: ${detailedReason}`);

        if (["HIGH", "CRITICAL"].includes(severity)) {
          await sendNotification(alert, features);
        }
      }
    } catch (err) {
      console.error(`[scoring-worker] Error for ${userId}: ${err.message}`);
    }
  }

  const duration = Date.now() - cycleStart.getTime();
  console.log(`[scoring-worker] Cycle complete in ${duration}ms`);
}

function startScoringWorker() {
  const expr = `*/${INTERVAL_MINUTES} * * * *`;
  console.log(`[scoring-worker] Starting. Running every ${INTERVAL_MINUTES} min.`);
  runScoringCycle();
  cron.schedule(expr, runScoringCycle);
}

module.exports = { startScoringWorker, runScoringCycle };
