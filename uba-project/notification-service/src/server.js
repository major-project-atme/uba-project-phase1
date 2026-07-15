require("dotenv").config();
const express = require("express");
const axios   = require("axios");
const cors    = require("cors");
const morgan  = require("morgan");

const app      = express();
const PORT     = process.env.PORT || 4002;
const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const CHAT_ID   = process.env.TELEGRAM_CHAT_ID;

app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

const SEVERITY_EMOJI = {
  CRITICAL: "🔴",
  HIGH:     "🟠",
  MEDIUM:   "🟡",
  LOW:      "🟢",
};

const SEVERITY_LABEL = {
  CRITICAL: "CRITICAL THREAT",
  HIGH:     "HIGH RISK",
  MEDIUM:   "MEDIUM RISK",
  LOW:      "LOW RISK",
};

function escapeMarkdown(text) {
  if (!text) return "";
  return String(text)
    .replace(/_/g, "\\_")
    .replace(/\*/g, "\\*")
    .replace(/\[/g, "\\[")
    .replace(/`/g, "\\`");
}

function formatTelegramMessage(payload) {
  const {
    userId, severity, riskScore,
    topReason, sessionWindowStart,
    features = {}, eventCounts = {},
  } = payload;

  const emoji = SEVERITY_EMOJI[severity] || "⚠️";
  const label = SEVERITY_LABEL[severity] || severity;

  const sessionTime = new Date(sessionWindowStart).toLocaleString("en-IN", {
    timeZone:  "Asia/Kolkata",
    dateStyle: "medium",
    timeStyle: "short",
  });

  // Build event summary
  const eventSummary = [];
  if (eventCounts.login > 0)
    eventSummary.push(`${eventCounts.login} login event${eventCounts.login > 1 ? "s" : ""}`);
  if (eventCounts.file_access > 0)
    eventSummary.push(`${eventCounts.file_access} file access${eventCounts.file_access > 1 ? "es" : ""}`);
  if (eventCounts.usb > 0)
    eventSummary.push(`${eventCounts.usb} USB event${eventCounts.usb > 1 ? "s" : ""}`);
  if (eventCounts.network > 0)
    eventSummary.push(`${eventCounts.network} network connection${eventCounts.network > 1 ? "s" : ""}`);

  // Build risk indicators
  const indicators = [];
  if (features.is_after_hours === 1.0)
    indicators.push(`⏰ Activity at ${features.login_hour}:00 (outside working hours)`);
  if (features.file_delete_ratio > 0.3)
    indicators.push(`🗑️ ${Math.round(features.file_delete_ratio * 100)}% file deletions`);
  if (features.file_access_count > 30)
    indicators.push(`📁 ${Math.round(features.file_access_count)} files accessed in 1 hour`);
  if (features.usb_connected === 1.0)
    indicators.push(`💾 USB device connected`);
  if (features.login_success_rate < 0.5 && features.login_count > 1)
    indicators.push(`🔐 Multiple failed logins`);
  if (features.sensitive_file_ratio > 0.3)
    indicators.push(`📄 Sensitive files accessed (PDF/ZIP/CSV)`);
  if (features.unique_destinations > 8)
    indicators.push(`🌐 ${Math.round(features.unique_destinations)} different network destinations`);

  const lines = [
    `${emoji} *UBA INSIDER THREAT ALERT*`,
    `*${escapeMarkdown(label)}*`,
    ``,
    `👤 *User:* \`${escapeMarkdown(userId)}\``,
    `📊 *Risk Score:* ${riskScore}/100`,
    `🕐 *Session Time:* ${escapeMarkdown(sessionTime)}`,
    ``,
    `*What Happened:*`,
    escapeMarkdown(topReason || "Anomalous behaviour detected"),
    ``,
  ];

  if (eventSummary.length > 0) {
    lines.push(`*Activity in this session:*`);
    lines.push(eventSummary.map(e => `• ${e}`).join("\n"));
    lines.push(``);
  }

  if (indicators.length > 0) {
    lines.push(`*Risk Indicators:*`);
    lines.push(indicators.join("\n"));
    lines.push(``);
  }

  lines.push(`*Action Required:*`);
  if (severity === "CRITICAL") {
    lines.push(`🚨 Immediate investigation required\\.`);
    lines.push(`Consider temporarily restricting user access\\.`);
  } else if (severity === "HIGH") {
    lines.push(`⚠️ Review user activity on the SOC Dashboard\\.`);
    lines.push(`Acknowledge or dismiss this alert within 1 hour\\.`);
  } else {
    lines.push(`ℹ️ Monitor user activity for further anomalies\\.`);
  }

  lines.push(``);
  lines.push(`🖥️ Open dashboard: http://localhost:5173`);

  return lines.join("\n");
}

async function sendTelegram(text) {
  if (!BOT_TOKEN || !CHAT_ID) {
    throw new Error("TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured in .env");
  }
  const url = `https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`;
  const res  = await axios.post(url, {
    chat_id:    CHAT_ID,
    text,
    parse_mode: "Markdown",
  }, { timeout: 10000 });
  return res.data;
}

// Main alert notification endpoint
app.post("/api/notify/telegram", async (req, res) => {
  try {
    const message = formatTelegramMessage(req.body);
    const result  = await sendTelegram(message);
    console.log(`[notification] ✅ Telegram sent | alert: ${req.body.alertId} | severity: ${req.body.severity}`);
    return res.status(200).json({
      success:          true,
      telegramMessageId: result.result?.message_id,
    });
  } catch (err) {
    console.error(`[notification] ❌ Telegram failed: ${err.message}`);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// Test endpoint — sends a real test message to your Telegram
app.post("/api/notify/test", async (req, res) => {
  try {
    const testMessage = formatTelegramMessage({
      alertId:            "TEST-001",
      userId:             "LENOVO",
      severity:           "HIGH",
      riskScore:          78,
      topReason:          "This is a test alert to verify your Telegram connection is working correctly.",
      sessionWindowStart: new Date().toISOString(),
      features: {
        is_after_hours:      1.0,
        login_hour:          2,
        file_access_count:   45,
        file_delete_ratio:   0.4,
        usb_connected:       1.0,
        login_success_rate:  1.0,
        login_count:         1,
        sensitive_file_ratio: 0.2,
        unique_destinations: 3,
      },
      eventCounts: { login: 1, file_access: 45, usb: 2, network: 12 },
    });
    await sendTelegram(testMessage);
    return res.status(200).json({ success: true, message: "Test notification sent to Telegram" });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.get("/health", (req, res) => {
  res.json({
    status:   "ok",
    service:  "notification-service",
    telegram: BOT_TOKEN ? "configured" : "NOT configured",
  });
});

app.listen(PORT, () => {
  console.log(`[notification-service] Listening on port ${PORT}`);
  console.log(`[notification-service] Telegram: ${BOT_TOKEN ? "✅ configured" : "❌ NOT configured"}`);
});
