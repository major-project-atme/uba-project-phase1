require("dotenv").config();
const express  = require("express");
const cors     = require("cors");
const morgan   = require("morgan");
const mongoose = require("mongoose");
const { processQuery } = require("./controllers/queryParser");

const app  = express();
const PORT = process.env.PORT || 4004;

app.use(cors());
app.use(express.json());
app.use(morgan("dev"));

app.get("/health", (req, res) => {
  res.json({ status: "ok", service: "chatbot-service" });
});

/**
 * POST /api/chat
 * Body: { query: "show HIGH alerts for LENOVO today" }
 * Returns: { text, intent, filters, result }
 */
app.post("/api/chat", async (req, res) => {
  const { query } = req.body;
  if (!query || typeof query !== "string" || query.trim().length === 0) {
    return res.status(400).json({ error: "query is required" });
  }

  try {
    const response = await processQuery(query.trim());
    return res.status(200).json(response);
  } catch (err) {
    console.error("[chatbot] Error:", err);
    return res.status(500).json({ error: err.message });
  }
});

/**
 * GET /api/chat/suggestions
 * Returns example queries the analyst can click on the dashboard
 */
app.get("/api/chat/suggestions", (req, res) => {
  res.json({
    suggestions: [
      "Show all HIGH alerts today",
      "Summarize alerts this week",
      "Who has the highest risk score?",
      "What files did LENOVO access today?",
      "Show CRITICAL alerts",
      "Show open alerts",
      "USB events today",
      "Login activity yesterday",
      "How many alerts last 7 days?",
      "Show network events for LENOVO",
    ],
  });
});

async function start() {
  await mongoose.connect(process.env.MONGO_URI);
  console.log("[chatbot-service] MongoDB connected");
  app.listen(PORT, () => {
    console.log(`[chatbot-service] Listening on port ${PORT}`);
    console.log(`[chatbot-service] Chat endpoint: POST http://localhost:${PORT}/api/chat`);
  });
}

start().catch(err => {
  console.error("Failed to start chatbot-service:", err);
  process.exit(1);
});
