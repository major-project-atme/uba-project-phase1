require("dotenv").config();
const express = require("express");
const axios   = require("axios");
const cors    = require("cors");
const morgan  = require("morgan");

const app  = express();
const PORT = process.env.PORT || 4002;

const BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const CHAT_ID   = process.env.TELEGRAM_CHAT_ID;

app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

// ---- Severity emoji map ----
const SEVERITY_EMOJI = {
  CRITICAL: "🔴",
  HIGH:     "🟠",
  MEDIUM:   "🟡",
  LOW:      "🟢",
};

// ---- Format a Telegram message ----
function formatTelegramMessage(payload) {
  const {
    alertId, userId, severity, riskScore,
    topReason, sessionWindowStart,
  } = payload;

  const emoji     = SEVERITY_EMOJI[severity] || "⚠️";
  const time      = new Date(sessionWindowStart).toLocaleString("en-IN", {
    timeZone: "Asia/Kolkata",
    dateStyle: "medium",
    timeStyle: "short",
  });

  return [
    `${emoji} *UBA SECURITY ALERT*`,
    ``,
    `*Severity:* ${severity}`,
    `*Risk Score:* ${riskScore}/100`,
    `*User:* \`${userId}\``,
    `*Session Time:* ${time}`,
    ``,
    `*Reason:* ${topReason || "Behavioural anomaly detected"}`,
    ``,
    `*Alert ID:* \`${alertId}\``,
    ``,
    `_Open the SOC Dashboard to investigate._`,
  ].join("\n");
}

// ---- Send to Telegram ----
async function sendTelegram(text) {
  if (!BOT_TOKEN || !CHAT_ID) {
    throw new Error("TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured");
  }

  const url = `https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`;
  const res = await axios.post(url, {
    chat_id:    CHAT_ID,
    text:       text,
    parse_mode: "Markdown",
  }, { timeout: 10000 });

  return res.data;
}

// ---- POST /api/notify/telegram ----
app.post("/api/notify/telegram", async (req, res) => {
  try {
    const message = formatTelegramMessage(req.body);
    const result  = await sendTelegram(message);
    console.log(`[notification-service] Telegram sent for alert ${req.body.alertId}`);
    return res.status(200).json({ success: true, telegramMessageId: result.result?.message_id });
  } catch (err) {
    console.error(`[notification-service] Telegram failed: ${err.message}`);
    return res.status(500).json({ success: false, error: err.message });
  }
});

// ---- POST /api/notify/test ---- send a test message
app.post("/api/notify/test", async (req, res) => {
  try {
    await sendTelegram(
      "✅ *UBA System Test*\n\nYour Telegram notifications are working correctly\\!\n\n_SOC Dashboard is connected\\._"
    );
    return res.status(200).json({ success: true, message: "Test notification sent" });
  } catch (err) {
    return res.status(500).json({ success: false, error: err.message });
  }
});

app.get("/health", (req, res) => {
  res.json({
    status: "ok",
    service: "notification-service",
    telegram: BOT_TOKEN ? "configured" : "NOT configured",
  });
});

app.listen(PORT, () => {
  console.log(`[notification-service] Listening on port ${PORT}`);
  console.log(`[notification-service] Telegram bot: ${BOT_TOKEN ? "✅ configured" : "❌ NOT configured"}`);
});
