require("dotenv").config();
const { execFile } = require("child_process");
const path  = require("path");
const fs    = require("fs");
const axios = require("axios");
const cron  = require("node-cron");

const INGESTION_URL = process.env.INGESTION_URL  || "http://localhost:4000/api/logs";
const API_KEY       = process.env.INGEST_API_KEY;
const POLL_MINUTES  = parseInt(process.env.POLL_MINUTES || "1", 10);
const SCRIPT_PATH   = path.join(__dirname, "get-events.ps1");
const STATE_FILE    = path.join(__dirname, ".collector-state.json");

if (!API_KEY) {
  console.error("[collector] INGEST_API_KEY is not set. Exiting.");
  process.exit(1);
}

// ----------------------------------------------------------------
// TIMESTAMP-BASED STATE (permanent fix — never breaks like RecordId did)
// We store the last successful collection time.
// New events = events with timestamp > lastCollectedAt
// Time always moves forward, so this never gets stuck.
// ----------------------------------------------------------------
function loadLastCollectedAt() {
  try {
    if (fs.existsSync(STATE_FILE)) {
      const state = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
      if (state.lastCollectedAt) {
        return new Date(state.lastCollectedAt);
      }
    }
  } catch {
    // Missing or corrupt state — start fresh
  }
  // First run: collect last 5 minutes
  return new Date(Date.now() - 5 * 60 * 1000);
}

function saveLastCollectedAt(timestamp) {
  try {
    fs.writeFileSync(STATE_FILE, JSON.stringify({
      lastCollectedAt: timestamp.toISOString(),
      updatedAt:       new Date().toISOString(),
    }, null, 2));
  } catch (err) {
    console.warn("[collector] Could not save state:", err.message);
  }
}

// ----------------------------------------------------------------
// POWERSHELL RUNNER
// ----------------------------------------------------------------
function fetchRealEvents(sinceDateTime) {
  return new Promise((resolve, reject) => {
    // Add 30s overlap buffer to catch events that arrive slightly late
    const sinceWithBuffer = new Date(sinceDateTime.getTime() - 30 * 1000);
    const minutesBack = Math.ceil((Date.now() - sinceWithBuffer.getTime()) / 60000) + 1;

    const args = [
      "-ExecutionPolicy", "Bypass",
      "-File",            SCRIPT_PATH,
      "-MinutesBack",     String(Math.min(minutesBack, 60)),
      "-SinceDateTime",   sinceWithBuffer.toISOString(),
    ];

    execFile("powershell", args, { maxBuffer: 1024 * 1024 * 20 }, (err, stdout, stderr) => {
      if (err) {
        return reject(new Error(`PowerShell failed: ${err.message}`));
      }

      // stderr is for diagnostic messages — log but don't fail
      if (stderr && stderr.trim()) {
        const errLines = stderr.trim().split("\n")
          .filter(l => l.trim().length > 0)
          .slice(0, 5); // limit noise
        if (errLines.length > 0) {
          console.log("[powershell]", errLines.join(" | "));
        }
      }

      // stdout must be ONLY JSON
      try {
        const trimmed = stdout.trim();
        if (!trimmed || trimmed === "null" || trimmed === "[]") return resolve([]);
        const parsed = JSON.parse(trimmed);
        resolve(Array.isArray(parsed) ? parsed : [parsed]);
      } catch (parseErr) {
        // Log the first 200 chars of bad output to help debug
        console.error("[collector] JSON parse failed:", parseErr.message);
        console.error("[collector] Raw output start:", stdout.slice(0, 200));
        resolve([]); // Don't crash — return empty and retry next cycle
      }
    });
  });
}

// ----------------------------------------------------------------
// SEND TO INGESTION SERVICE
// ----------------------------------------------------------------
async function sendToIngestionService(events) {
  if (events.length === 0) return true;
  try {
    const response = await axios.post(INGESTION_URL, events, {
      headers: { "x-api-key": API_KEY, "Content-Type": "application/json" },
      timeout: 15000,
    });
    console.log(
      `[collector] ✅ inserted: ${response.data.insertedCount}` +
      ` rejected: ${response.data.rejectedCount}`
    );
    if (response.data.rejectedCount > 0) {
      console.warn("[collector] Rejected sample:", JSON.stringify(response.data.rejected?.[0]));
    }
    return true;
  } catch (err) {
    if (err.response) {
      console.error(`[collector] API error ${err.response.status}:`, err.response.data);
    } else {
      console.error(`[collector] Cannot reach ingestion service: ${err.message}`);
    }
    return false;
  }
}

// ----------------------------------------------------------------
// MAIN CYCLE
// ----------------------------------------------------------------
async function runCycle() {
  const cycleStart      = new Date();
  const lastCollectedAt = loadLastCollectedAt();

  console.log(
    `\n[collector] ${cycleStart.toLocaleTimeString()}` +
    ` | since ${lastCollectedAt.toLocaleTimeString()}`
  );

  let rawEvents;
  try {
    rawEvents = await fetchRealEvents(lastCollectedAt);
  } catch (err) {
    console.error("[collector] Fetch failed:", err.message);
    return;
  }

  // PRIMARY DEDUP: timestamp filter — only events newer than lastCollectedAt
  const newEvents = rawEvents.filter(e => {
    if (!e.eventTimestamp) return true;
    return new Date(e.eventTimestamp) > lastCollectedAt;
  });

  // SAFETY NET: dedupe by rawEventId in case any slipped through
  const seenIds    = new Set();
  const dedupedEvents = newEvents.filter(e => {
    if (!e.rawEventId || seenIds.has(e.rawEventId)) return false;
    seenIds.add(e.rawEventId);
    return true;
  });

  if (dedupedEvents.length === 0) {
    console.log("[collector] No new events");
  } else {
    // Show breakdown by type
    const byType = {};
    for (const e of dedupedEvents) {
      byType[e.eventType] = (byType[e.eventType] || 0) + 1;
    }
    console.log(
      `[collector] ${dedupedEvents.length} new: ` +
      Object.entries(byType).map(([t, c]) => `${c} ${t}`).join(", ")
    );
  }

  const sent = await sendToIngestionService(dedupedEvents);

  // Only advance timestamp after successful send
  if (sent) {
    saveLastCollectedAt(cycleStart);
  } else {
    console.warn("[collector] Send failed — will retry next cycle");
  }
}

// ----------------------------------------------------------------
// ENTRY POINT
// ----------------------------------------------------------------
const runOnce = process.argv.includes("--once");
if (runOnce) {
  runCycle().then(() => process.exit(0));
} else {
  console.log(`[collector] Starting. Polling every ${POLL_MINUTES} min.`);
  console.log(`[collector] Target: ${INGESTION_URL}`);
  runCycle();
  cron.schedule(`*/${POLL_MINUTES} * * * *`, runCycle);
}
