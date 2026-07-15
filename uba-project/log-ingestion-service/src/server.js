require("dotenv").config();
const express = require("express");
const cors = require("cors");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");

const { connectDB } = require("./config/db");
const logRoutes = require("./routes/logRoutes");

const app = express();
const PORT = process.env.PORT || 4000;

app.use(cors()); // local dev: allow dashboard (different port) to call this API
app.use(express.json({ limit: "2mb" }));
app.use(morgan("dev"));

// Basic rate limiting on the ingest endpoint to protect against runaway
// collector bugs or accidental floods (NFR-5 in the PRD).
const ingestLimiter = rateLimit({
  windowMs: 1000, // 1 second
  max: 200, // generous for local dev; tune for production
  standardHeaders: true,
  legacyHeaders: false,
});
app.use("/api/logs", ingestLimiter);

app.get("/health", (req, res) => {
  res.status(200).json({ status: "ok", service: "log-ingestion-service" });
});

app.use("/api", logRoutes);

// Centralized error handler — catches anything thrown in controllers
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

async function start() {
  await connectDB();
  app.listen(PORT, () => {
    console.log(`[log-ingestion-service] listening on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error("Failed to start log-ingestion-service:", err);
  process.exit(1);
});
